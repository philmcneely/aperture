/**
 * Deterministic synthetic fleet for the quickstart/dashboard demo.
 * Explicit command only (`aperture-server demo seed`); never runs at
 * server startup. All rows are namespaced demo-* so a real fleet is
 * not touched. Re-running is idempotent.
 */
import { createHash } from 'node:crypto';
import { like } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { persistBatch, persistCheckin } from '../db/persist.js';
import { rebuildIdentityGraph } from '../findings/identity.js';
import { runDetections, upsertFinding } from '../findings/engine.js';
import { DEFAULT_POLICY, evaluateNewActions } from '../policy/engine.js';
import { createHolds } from '../governance/holds.js';
import { providerSpend } from '../db/schema7.js';
import { agentSkills } from '../db/schema.js';
import type { IngestBatch, Session, ActionEvent } from '../schema/events.js';

const MACHINE = 'demo-laptop-01';
const HOST = 'demo-macbook';
const OWNER = 'demo@aperture.local';
const hex = (s: string): string => createHash('sha256').update(s).digest('hex').slice(0, 24);
const day = (d: Date): string => d.toISOString().slice(0, 10);

function action(session: Session, seq: number, ts: Date, toolName: string, cls: ActionEvent['toolClass'], input: string, host?: string): ActionEvent {
  return {
    eventId: `evt_${hex(`${session.sessionId}|${seq}`)}`,
    sessionId: session.sessionId,
    turnId: seq === 1 ? `turn_${hex(session.sessionId)}` : undefined,
    seq,
    ts: ts.toISOString(),
    toolName,
    kind: 'bash',
    toolClass: cls,
    input,
    targetHost: host,
    ...(cls === 'dangerous' ? { riskSignals: ['private_data_reach', 'untrusted_content', 'egress_path'] as ActionEvent['riskSignals'] } : {}),
  };
}

function demoBatch(now: Date): IngestBatch {
  const session = (slug: string, agent: string, tool: string, daysAgo: number, branch: string): Session => {
    const startedAt = new Date(now.getTime() - daysAgo * 86_400_000);
    const id = `sess_${hex(`demo-${slug}`)}`;
    const attrib = { userEmail: OWNER, machineId: MACHINE, hostname: HOST, agentId: agent, toolSlug: tool };
    const s: Session = {
      sessionId: id,
      externalSessionId: `demo-${slug}`,
      attribution: attrib,
      startedAt: startedAt.toISOString(),
      endedAt: new Date(startedAt.getTime() + 3_600_000).toISOString(),
      repoRemote: 'https://github.com/example/demo-app',
      gitBranch: branch,
      turns: [{
        turnId: `turn_${hex(id)}`,
        ts: startedAt.toISOString(),
        modelProvider: tool === 'codex' ? 'openai' : tool === 'opencode' ? 'anthropic' : undefined,
        modelSlug: 'demo-model',
        inputTokens: 1_240,
        outputTokens: 380,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
        toolCallCount: 8,
      }],
      actions: [],
    };
    for (let i = 0; i < 8; i++) {
      const ts = new Date(startedAt.getTime() + (i * 7 + 2) * 60_000);
      const kind = i % 4;
      if (kind === 0) s.actions.push(action(s, i + 1, ts, 'Read', 'read', 'src/config.ts'));
      else if (kind === 1) s.actions.push(action(s, i + 1, ts, 'Edit', 'write', 'src/config.ts'));
      else if (kind === 2) s.actions.push(action(s, i + 1, ts, 'Bash', 'write', 'npm test', 'registry.npmjs.org'));
      else s.actions.push(action(s, i + 1, ts, 'WebFetch', 'sensitive', 'GET release notes', 'api.github.com'));
    }
    return s;
  };

  const claude = session('claude-review', 'claude-code:demo-review', 'claude-code', 1, 'review/login');
  const codex = session('codex-fix', 'codex:demo-fix', 'codex', 3, 'fix/token-expiry');
  const opencode = session('opencode-ship', 'opencode:demo-ship', 'opencode', 6, 'ship/v0.11');
  // One deliberate dangerous action: policy projection creates a
  // would_block decision, which becomes an approval hold.
  codex.actions.push(action(codex, 9, new Date(codex.startedAt), 'Bash', 'dangerous', 'rm -rf /tmp/demo-cache', 'paste.rs'));

  const nowDay = day(now);
  return {
    batchId: 'batch_demo_fleet_v1',
    schemaVersion: 1,
    attribution: { userEmail: OWNER, machineId: MACHINE, hostname: HOST, agentId: 'claude-code:demo-review', toolSlug: 'claude-code' },
    pushedAt: now.toISOString(),
    sessions: [claude, codex, opencode],
    inventory: [
      { toolSlug: 'claude-code', detectedVia: 'binary', detail: 'Claude Code (synthetic)' },
      { toolSlug: 'codex', detectedVia: 'binary', detail: 'Codex CLI (synthetic)' },
      { toolSlug: 'opencode', detectedVia: 'binary', detail: 'OpenCode (synthetic)' },
    ],
    appAccounts: [
      { app: 'cursor', accountEmail: 'demo@aperture.local', plan: 'pro', source: '/demo/state.vscdb' },
      { app: 'chatgpt', accountEmail: 'personal@example.com', source: '/demo/auth.json' },
    ],
    browserUse: [{
      browser: 'chrome', source: '/demo/History', domains: [
        { domain: 'chatgpt.com', visits: 28, firstDay: nowDay, lastDay: nowDay },
        { domain: 'claude.ai', visits: 19, firstDay: nowDay, lastDay: nowDay },
      ],
    }],
    assistantUse: [{ source: '/demo/knowledgeC.db', bundles: [
      { bundleId: 'com.apple.Siri', uses: 6, firstDay: nowDay, lastDay: nowDay },
    ] }],
    mcpServers: [
      { tool: 'claude-code', name: 'github', transport: 'stdio', command: 'demo-mcp', source: '/demo/settings.json', binaryPath: '/usr/local/bin/demo-mcp', binaryHash: 'c'.repeat(64), hasInlineSecret: false },
      { tool: 'codex', name: 'filesystem', transport: 'stdio', command: 'demo-mcp', source: '/demo/settings.json', binaryPath: '/usr/local/bin/demo-mcp', binaryHash: 'd'.repeat(64), hasInlineSecret: false },
    ],
    skills: [
      { tool: 'claude-code', name: 'review-auth', path: '/demo/skills/review-auth', hasSkillMd: true, kind: 'skill', description: 'Review authentication changes', contentHash: 'e'.repeat(64) },
      { tool: 'opencode', name: 'release', path: '/demo/skills/release', hasSkillMd: true, kind: 'skill', description: 'Prepare a release', contentHash: 'f'.repeat(64) },
    ],
  };
}

export async function seedDemoData(db: Db): Promise<{ machine: string; sessions: number; actions: number; findings: number }> {
  const now = new Date();
  const batch = demoBatch(now);
  const persisted = await persistBatch(db, batch);
  await persistCheckin(db, {
    machineId: MACHINE, hostname: HOST, userEmail: OWNER,
    intervalMinutes: 30, pushedAt: now.toISOString(),
    batchesAcked: 1, sessionsShipped: 3, durationMs: 1200,
    sourcesPresent: ['claude-code', 'codex', 'opencode', 'browser-history'], sourceErrors: [],
  });
  await rebuildIdentityGraph(db);
  await evaluateNewActions(db, DEFAULT_POLICY);
  await runDetections(db);
  let created = 0;
  created += (await upsertFinding(db, {
    rule: 'trifecta_critical', severity: 'critical', anchor: 'demo-exfil-attempt',
    machineId: MACHINE, agentId: 'codex:demo-fix', ownerEmail: OWNER,
    title: 'Potential token exfiltration after untrusted release notes',
    evidence: { targetHost: 'paste.rs', riskSignals: ['private_data_reach', 'untrusted_content', 'egress_path'], demo: true },
  })) === 'created' ? 1 : 0;
  created += (await upsertFinding(db, {
    rule: 'secret_shaped_input', severity: 'high', anchor: 'demo-prompt-key',
    machineId: MACHINE, agentId: 'claude-code:demo-review', ownerEmail: OWNER,
    title: 'Credential-shaped prompt content blocked by prevention hook',
    evidence: { pattern: 'github_token', masked: 'ghp_…d3mo', demo: true },
  })) === 'created' ? 1 : 0;
  await createHolds(db);

  // Visible drift for the coverage page.
  await db.update(agentSkills).set({ prevContentHash: '1'.repeat(64) }).where(like(agentSkills.path, '/demo/%'));
  // Billed spend over two weeks (provider plane; synthetic dollars).
  for (let i = 0; i < 14; i++) {
    const d = new Date(now.getTime() - i * 86_400_000);
    await db.insert(providerSpend).values({
      id: `spend_demo_${i}`, provider: 'demo-openai', day: day(d), model: 'demo-model',
      costUsd: Number((5 + (i % 5) * 1.75).toFixed(2)), inputTokens: 12_000 + i * 80, outputTokens: 2_000,
    }).onConflictDoNothing();
  }
  return {
    machine: MACHINE,
    sessions: persisted.dedupedBatch ? 0 : persisted.sessions,
    actions: persisted.dedupedBatch ? 0 : persisted.actions,
    findings: created,
  };
}
