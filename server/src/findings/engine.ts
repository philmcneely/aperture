/**
 * Findings engine — deterministic detection over the persisted telemetry.
 *
 * Contract: every finding is fingerprinted sha256(rule|anchor), UNIQUE.
 * Re-scans are idempotent: recurrence updates last_seen_at and
 * occurrence_count on the same row. Evidence is bounded (≤1KB serialized)
 * and redacted. Findings are leads for a human, never automated
 * conclusions — status transitions are human actions, audit-logged.
 *
 * Rules (plan §7):
 *   trifecta_session   — private-data reach + untrusted content + egress
 *                        path co-occur in one session (high)
 *   injection_sequence — untrusted-content fetch followed by a
 *                        write/destructive/dangerous action (high)
 *   destructive_call   — destructive-class action executed (warn)
 *   remote_script_hook — hook pipes a remote payload into a shell (high)
 *   inline_mcp_secret  — MCP config carries an inline credential (high)
 *   plaintext_token    — credential found in a machine home (high when
 *                        world-readable, else warn)
 *   unowned_agent      — agent owner is a @local fallback identity (warn)
 */
import { createHash, randomUUID } from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { actionEvents, sessions, mcpServers, credentialFindings, agentHooks } from '../db/schema.js';
import { findings, agents } from '../db/schema2.js';
import { appendAudit } from '../audit/chain.js';

export type Severity = 'info' | 'warn' | 'high' | 'critical';

export interface FindingCandidate {
  rule: string;
  severity: Severity;
  anchor: string;
  machineId?: string;
  agentId?: string;
  ownerEmail?: string;
  title: string;
  evidence: Record<string, unknown>;
}

export function fingerprint(rule: string, anchor: string): string {
  return createHash('sha256').update(`${rule}|${anchor}`).digest('hex');
}

/** Bound evidence so a finding row can never carry unbounded content. */
function boundEvidence(ev: Record<string, unknown>): Record<string, unknown> {
  const s = JSON.stringify(ev);
  if (s.length <= 1024) return ev;
  const { matchedEvents, ...original } = ev;
  if (matchedEvents) return boundEvidence(original);
  return { truncated: true, summary: s.slice(0, 900) };
}

export interface UpsertStats {
  created: number;
  recurred: number;
  /** Newly-created findings (for immediate alerting). */
  createdFindings: FindingCandidate[];
}

/** Idempotent upsert: new fingerprint inserts; known fingerprint recurs. */
export async function upsertFinding(db: Db, f: FindingCandidate): Promise<'created' | 'recurred'> {
  const id = fingerprint(f.rule, f.anchor);
  const inserted = await db
    .insert(findings)
    .values({
      id,
      rule: f.rule,
      severity: f.severity,
      anchor: f.anchor,
      machineId: f.machineId,
      agentId: f.agentId,
      ownerEmail: f.ownerEmail,
      title: f.title,
      evidence: boundEvidence(f.evidence),
    })
    .onConflictDoNothing()
    .returning({ id: findings.id });
  if (inserted.length > 0) return 'created';
  await db
    .update(findings)
    .set({
      lastSeenAt: sql`now()`,
      occurrenceCount: sql`${findings.occurrenceCount} + 1`,
    })
    .where(eq(findings.id, id));
  return 'recurred';
}

const TRIFECTA = ['private_data_reach', 'untrusted_content', 'egress_path'] as const;

/** Scan persisted telemetry and raise findings. Returns per-rule counts. */
export async function runDetections(db: Db): Promise<UpsertStats> {
  const stats: UpsertStats = { created: 0, recurred: 0, createdFindings: [] };
  const raise = async (f: FindingCandidate): Promise<void> => {
    const r = await upsertFinding(db, f);
    if (r === 'created') {
      stats.created++;
      stats.createdFindings.push(f);
    } else {
      stats.recurred++;
    }
  };

  // ── session-grain rules ─────────────────────────────────────────────
  const sessRows = await db.select().from(sessions).limit(2000);
  for (const s of sessRows) {
    const actions = await db
      .select()
      .from(actionEvents)
      .where(eq(actionEvents.sessionId, s.id))
      .orderBy(actionEvents.seq)
      .limit(5000);
    if (actions.length === 0) continue;

    const firstEvent = new Map<string, string>();
    for (const a of actions) {
      for (const sig of a.riskSignals ?? []) {
        if (!firstEvent.has(sig)) firstEvent.set(sig, a.id);
      }
    }

    if (TRIFECTA.every((sig) => firstEvent.has(sig))) {
      await raise({
        rule: 'trifecta_session',
        severity: 'high',
        anchor: s.id,
        machineId: s.machineId,
        agentId: s.agentId,
        ownerEmail: s.userEmail,
        title: `Session combines private-data reach, untrusted content, and an egress path`,
        evidence: {
          sessionId: s.id,
          tool: s.toolSlug,
          signals: [...firstEvent.keys()].slice(0, 8),
          matchedEvents: Object.fromEntries(TRIFECTA.map((sig) => [sig, firstEvent.get(sig)])),
          actionCount: actions.length,
        },
      });
    }

    let untrusted: (typeof actions)[number] | undefined;
    for (const a of actions) {
      if (a.riskSignals?.includes('untrusted_content')) {
        untrusted = a;
        continue;
      }
      if (
        untrusted &&
        (a.toolClass === 'write' || a.toolClass === 'destructive' || a.toolClass === 'dangerous')
      ) {
        await raise({
          rule: 'injection_sequence',
          severity: 'high',
          anchor: `${s.id}|${a.id}`,
          machineId: s.machineId,
          agentId: s.agentId,
          ownerEmail: s.userEmail,
          title: `Untrusted content followed by a ${a.toolClass} action in the same session`,
          evidence: {
            sessionId: s.id,
            matchedEvents: { untrusted_content: untrusted.id, followup: a.id },
            untrustedTool: untrusted.toolName,
            followupTool: a.toolName,
            followupClass: a.toolClass,
            input: a.input?.slice(0, 200),
          },
        });
        break;
      }
    }

    // destructive_call: one durable finding per (session, tool).
    const seenDestructive = new Set<string>();
    for (const a of actions) {
      if (a.toolClass !== 'destructive' || seenDestructive.has(a.toolName)) continue;
      seenDestructive.add(a.toolName);
      await raise({
        rule: 'destructive_call',
        severity: 'warn',
        anchor: `${s.id}|${a.toolName}`,
        machineId: s.machineId,
        agentId: s.agentId,
        ownerEmail: s.userEmail,
        title: `Destructive-class action executed: ${a.toolName}`,
        evidence: { sessionId: s.id, tool: a.toolName, input: a.input?.slice(0, 200) },
      });
    }
  }

  // ── config-grain rules ──────────────────────────────────────────────
  for (const h of await db.select().from(agentHooks).limit(1000)) {
    if (!h.remoteScript) continue;
    await raise({
      rule: 'remote_script_hook',
      severity: 'high',
      anchor: h.id,
      machineId: h.machineId,
      title: `${h.tool} hook pipes a remote payload into a shell (${h.event})`,
      evidence: { event: h.event, command: h.command.slice(0, 200), source: h.source },
    });
  }

  for (const m of await db.select().from(mcpServers).limit(1000)) {
    if (!m.hasInlineSecret) continue;
    await raise({
      rule: 'inline_mcp_secret',
      severity: 'high',
      anchor: m.id,
      machineId: m.machineId,
      title: `MCP server "${m.name}" (${m.tool}) carries an inline credential`,
      evidence: { name: m.name, transport: m.transport, source: m.source },
    });
  }

  for (const c of await db.select().from(credentialFindings).limit(1000)) {
    // Prompt-side exposures are a distinct, CRITICAL rule: the secret
    // already reached the model provider — rotation is the response.
    if (c.source.startsWith('prompt:')) {
      await raise({
        rule: 'secret_in_prompt',
        severity: 'critical',
        anchor: c.id,
        machineId: c.machineId,
        title: `${c.pattern} pasted into an agent prompt (${c.source}) — rotate this credential`,
        evidence: { pattern: c.pattern, redacted: c.redacted, session: c.source },
      });
      continue;
    }
    await raise({
      rule: 'plaintext_token',
      severity: c.worldReadable ? 'high' : 'warn',
      anchor: c.id,
      machineId: c.machineId,
      title: `Plaintext ${c.pattern} in ${c.source}${c.worldReadable ? ' (world-readable)' : ''}`,
      evidence: { pattern: c.pattern, redacted: c.redacted, worldReadable: c.worldReadable },
    });
  }

  // ── identity rules ──────────────────────────────────────────────────
  for (const a of await db.select().from(agents).limit(1000)) {
    if (!a.ownerEmail.endsWith('@local')) continue;
    await raise({
      rule: 'unowned_agent',
      severity: 'warn',
      anchor: a.id,
      machineId: a.machineId,
      agentId: a.agentId,
      title: `Agent ${a.agentId} has no resolvable human owner`,
      evidence: { agentId: a.agentId, hostname: a.hostname },
    });
  }

  // personal_account: an app signed into an email that differs from the
  // machine's dominant collector identity. Corporate-domain policy is
  // config (APERTURE_CORPORATE_DOMAINS); without it, any mismatch from
  // the machine owner is flagged for review.
  const { appAccounts } = await import('../db/schema8.js');
  const { machines } = await import('../db/schema.js');
  const machineRows = await db.select().from(machines).limit(1000);
  const ownerByMachine = new Map(machineRows.map((m) => [m.machineId, m.userEmail]));
  for (const acct of await db.select().from(appAccounts).limit(1000)) {
    const owner = ownerByMachine.get(acct.machineId);
    if (!owner || acct.accountEmail.toLowerCase() === owner.toLowerCase()) continue;
    await raise({
      rule: 'personal_account',
      severity: 'warn',
      anchor: acct.id,
      machineId: acct.machineId,
      ownerEmail: owner,
      title: `${acct.app} signed into ${acct.accountEmail} — not the machine owner (${owner})`,
      evidence: { app: acct.app, accountEmail: acct.accountEmail, machineOwner: owner, plan: acct.plan },
    });
  }

  // ── supply-chain drift (plan G) ─────────────────────────────────────
  // A skill/hook/MCP binary whose content hash changed between scans
  // is a lead: legitimate update OR silent tampering (typosquat swap,
  // poisoned skill). Hashes only — content never ships.
  const { agentSkills: skillsTbl, agentHooks: hooksTbl, mcpServers: mcpTbl } = await import('../db/schema.js');
  for (const sk of await db.select().from(skillsTbl).limit(1000)) {
    if (!sk.prevContentHash || !sk.contentHash || sk.prevContentHash === sk.contentHash) continue;
    await raise({
      rule: 'skill_drift',
      severity: 'warn',
      anchor: sk.id,
      machineId: sk.machineId,
      ownerEmail: ownerByMachine.get(sk.machineId),
      title: `Skill ${sk.name} (${sk.tool}) content changed since last scan`,
      evidence: { tool: sk.tool, name: sk.name, path: sk.path, prevHash: sk.prevContentHash, newHash: sk.contentHash },
    });
  }
  for (const h of await db.select().from(hooksTbl).limit(1000)) {
    if (!h.prevContentHash || !h.contentHash || h.prevContentHash === h.contentHash) continue;
    await raise({
      rule: 'hook_drift',
      severity: 'high',
      anchor: h.id,
      machineId: h.machineId,
      ownerEmail: ownerByMachine.get(h.machineId),
      title: `Hook script for ${h.tool} ${h.event} changed since last scan`,
      evidence: { tool: h.tool, event: h.event, source: h.source, prevHash: h.prevContentHash, newHash: h.contentHash },
    });
  }
  for (const m of await db.select().from(mcpTbl).limit(1000)) {
    if (!m.prevBinaryHash || !m.binaryHash || m.prevBinaryHash === m.binaryHash) continue;
    await raise({
      rule: 'mcp_binary_drift',
      severity: 'high',
      anchor: m.id,
      machineId: m.machineId,
      ownerEmail: ownerByMachine.get(m.machineId),
      title: `MCP server ${m.name} (${m.tool}) binary changed since last scan`,
      evidence: { tool: m.tool, name: m.name, binaryPath: m.binaryPath, prevHash: m.prevBinaryHash, newHash: m.binaryHash },
    });
  }

  return stats;
}

const TRANSITIONS: Record<string, string[]> = {
  acknowledge: ['open'],
  resolve: ['open', 'acknowledged'],
  ignore: ['open', 'acknowledged'],
  reopen: ['resolved', 'ignored'],
};

export async function transitionFinding(
  db: Db,
  id: string,
  action: keyof typeof TRANSITIONS,
  actor: string,
): Promise<{ ok: boolean; status?: string; error?: string }> {
  const allowed = TRANSITIONS[action];
  if (!allowed) return { ok: false, error: 'unknown action' };
  const [row] = await db.select().from(findings).where(eq(findings.id, id)).limit(1);
  if (!row) return { ok: false, error: 'not found' };
  if (!allowed.includes(row.status)) {
    return { ok: false, error: `cannot ${action} a ${row.status} finding` };
  }
  const next = action === 'reopen' ? 'open' : action === 'acknowledge' ? 'acknowledged' : action === 'resolve' ? 'resolved' : 'ignored';
  await db.update(findings).set({ status: next }).where(and(eq(findings.id, id), eq(findings.status, row.status)));
  await appendAudit(db, {
    id: randomUUID(),
    actor,
    action: `finding.${action}`,
    target: id,
    detail: { from: row.status, to: next, rule: row.rule },
  });
  return { ok: true, status: next };
}
