/**
 * Coverage API — read views over the discovery surfaces that landed
 * with the coverage arcs: app accounts, browser AI-chat usage, macOS
 * assistant usage, and supply-chain fingerprints (skills/hooks/MCP).
 * Read-only; analyst+ for fleet-wide views, viewers row-scoped by
 * machine owner where applicable.
 */
import { Hono } from 'hono';
import { desc } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { agentSkills, agentHooks, mcpServers } from '../db/schema.js';
import { appAccounts } from '../db/schema8.js';
import { browserUsage, assistantUsage } from '../db/schema11.js';
import { requireRole } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';
import { intParam } from './params.js';

export interface CoverageApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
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

  return app;
}
