/**
 * Dedup-by-design persistor: every row keyed deterministically, upserted.
 * Re-pushes merge (widen time windows, keep largest counters) — never
 * duplicate. Counts returned reflect rows that actually landed.
 */
import { createHash } from 'node:crypto';
import { sql, eq, and, notInArray } from 'drizzle-orm';
import type { Db } from './client.js';
import {
  sessions, turns, actionEvents, mcpServers, credentialFindings,
  machineTools, agentHooks, agentSkills, machines, ingestBatches,
} from './schema.js';
import type { ActionEvent, IngestBatch, Session } from '../schema/events.js';
import type { Checkin } from '../api/collector.js';
import { indicators } from './schema13.js';
import type { IndicatorPivot } from './schema13.js';
import { machineCoverage } from './schema15.js';
import { extractActionIndicators, MAX_INDICATORS_PER_BATCH, MAX_PIVOTS_PER_INDICATOR } from '../indicators/extract.js';

function hashId(prefix: string, ...parts: (string | number)[]): string {
  const h = createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 32);
  return `${prefix}_${h}`;
}

export interface PersistStats {
  sessions: number;
  turns: number;
  actions: number;
  mcpServers: number;
  credentials: number;
  inventory: number;
  hooks: number;
  skills: number;
  indicators: number;
  dedupedBatch: boolean;
}

export async function persistBatch(db: Db, batch: IngestBatch): Promise<PersistStats> {
  const stats: PersistStats = {
    sessions: 0, turns: 0, actions: 0, mcpServers: 0,
    credentials: 0, inventory: 0, hooks: 0, skills: 0, indicators: 0, dedupedBatch: false,
  };
  const machineId = batch.attribution.machineId;

  // Batch-level dedup: a replayed batch acks without re-processing.
  const prior = await db
    .insert(ingestBatches)
    .values({ batchId: batch.batchId, machineId, sessionCount: batch.sessions.length })
    .onConflictDoNothing()
    .returning({ id: ingestBatches.batchId });
  if (prior.length === 0) {
    stats.dedupedBatch = true;
    return stats;
  }

  const seenIndicatorKeys = new Set<string>();
  for (const s of batch.sessions) {
    const insertedActions = await persistSession(db, s);
    stats.sessions++;
    stats.turns += s.turns.length;
    stats.actions += s.actions.length;
    for (const ev of insertedActions) {
      for (const match of extractActionIndicators(ev)) {
        const id = hashId('ind', s.attribution.machineId, s.attribution.userEmail, match.type, match.value);
        if (!seenIndicatorKeys.has(id)) {
          if (seenIndicatorKeys.size >= MAX_INDICATORS_PER_BATCH) continue;
          seenIndicatorKeys.add(id);
        }
        const seenAt = new Date(ev.ts);
        const pivot: IndicatorPivot = {
          eventId: ev.eventId,
          sessionId: s.sessionId,
          agentId: s.attribution.agentId,
          toolSlug: s.attribution.toolSlug,
          machineId: s.attribution.machineId,
          ...(ev.subAgentId ? { subAgentId: ev.subAgentId } : {}),
        };
        await db.insert(indicators).values({
          id, type: match.type, value: match.value,
          machineId: s.attribution.machineId, ownerEmail: s.attribution.userEmail,
          count: 1, firstSeenAt: seenAt, lastSeenAt: seenAt, samplePivots: [pivot],
        }).onConflictDoUpdate({
          target: indicators.id,
          set: {
            count: sql`${indicators.count} + 1`,
            firstSeenAt: sql`LEAST(${indicators.firstSeenAt}, EXCLUDED.first_seen_at)`,
            lastSeenAt: sql`GREATEST(${indicators.lastSeenAt}, EXCLUDED.last_seen_at)`,
            samplePivots: sql`(
              SELECT COALESCE(jsonb_agg(v ORDER BY ord), '[]'::jsonb)
              FROM jsonb_array_elements(${indicators.samplePivots} || EXCLUDED.sample_pivots)
                WITH ORDINALITY AS t(v, ord)
              WHERE ord <= ${MAX_PIVOTS_PER_INDICATOR}
            )`,
          },
        });
        stats.indicators++;
      }
    }
    // Prompt-secret exposures fold into the credential plane with a
    // prompt: source marker — redacted evidence only, dedup per
    // (machine, session, pattern).
    for (const ps of s.promptSecrets ?? []) {
      const id = hashId('cred', s.attribution.machineId, `prompt:${s.sessionId}`, ps.pattern, ps.redacted);
      await db.insert(credentialFindings).values({
        id, machineId: s.attribution.machineId,
        source: `prompt:${s.externalSessionId}`,
        pattern: ps.pattern, redacted: ps.redacted, worldReadable: false,
      }).onConflictDoUpdate({
        target: credentialFindings.id,
        set: { lastSeenAt: sql`now()`, occurrenceCount: sql`${credentialFindings.occurrenceCount} + 1` },
      });
      stats.credentials++;
    }
  }

  for (const m of batch.mcpServers ?? []) {
    const id = hashId('mcp', machineId, m.tool, m.name, m.transport, m.command ?? '', m.urlHost ?? '');
    // Supply-chain drift: a changed binary hash on the SAME server
    // identity is recorded (finding engine raises mcp_binary_drift).
    const [prior] = await db.select({ h: mcpServers.binaryHash }).from(mcpServers).where(eq(mcpServers.id, id)).limit(1);
    const drifted = prior?.h && m.binaryHash && prior.h !== m.binaryHash;
    await db.insert(mcpServers).values({
      id, machineId, tool: m.tool, name: m.name, transport: m.transport,
      command: m.command, urlHost: m.urlHost, envKeys: m.envKeys,
      hasInlineSecret: m.hasInlineSecret, source: m.source,
      binaryPath: m.binaryPath, binaryHash: m.binaryHash,
    }).onConflictDoUpdate({
      target: mcpServers.id,
      set: {
        lastSeenAt: sql`now()`, hasInlineSecret: m.hasInlineSecret, envKeys: m.envKeys,
        binaryPath: m.binaryPath, binaryHash: m.binaryHash,
        ...(drifted ? { prevBinaryHash: prior!.h } : {}),
      },
    });
    stats.mcpServers++;
  }

  for (const c of batch.secretExposures ?? []) {
    const id = hashId('cred', machineId, c.source, c.pattern, c.redacted);
    await db.insert(credentialFindings).values({
      id, machineId, source: c.source, pattern: c.pattern,
      redacted: c.redacted, worldReadable: c.worldReadable,
    }).onConflictDoUpdate({
      target: credentialFindings.id,
      set: {
        lastSeenAt: sql`now()`,
        occurrenceCount: sql`${credentialFindings.occurrenceCount} + 1`,
        worldReadable: c.worldReadable,
      },
    });
    stats.credentials++;
  }

  for (const it of batch.inventory ?? []) {
    const id = hashId('inv', machineId, it.toolSlug, it.detectedVia, it.detail);
    await db.insert(machineTools).values({
      id, machineId, toolSlug: it.toolSlug, detectedVia: it.detectedVia,
      detail: it.detail, version: it.version,
    }).onConflictDoUpdate({ target: machineTools.id, set: { lastSeenAt: sql`now()`, version: it.version } });
    stats.inventory++;
  }

  for (const h of batch.hooks ?? []) {
    // The redacted command is part of identity: a changed script is a NEW hook.
    const id = hashId('hook', machineId, h.tool, h.event, h.command);
    const [prior] = await db.select({ h: agentHooks.contentHash }).from(agentHooks).where(eq(agentHooks.id, id)).limit(1);
    const drifted = prior?.h && h.contentHash && prior.h !== h.contentHash;
    await db.insert(agentHooks).values({
      id, machineId, tool: h.tool, event: h.event, matcher: h.matcher,
      command: h.command, remoteScript: h.remoteScript,
      worldReadable: h.worldReadable, source: h.source, contentHash: h.contentHash,
    }).onConflictDoUpdate({
      target: agentHooks.id,
      set: { lastSeenAt: sql`now()`, contentHash: h.contentHash, ...(drifted ? { prevContentHash: prior!.h } : {}) },
    });
    stats.hooks++;
  }

  for (const sk of batch.skills ?? []) {
    const id = hashId('skill', machineId, sk.tool, sk.path);
    const [prior] = await db.select({ h: agentSkills.contentHash }).from(agentSkills).where(eq(agentSkills.id, id)).limit(1);
    const drifted = prior?.h && sk.contentHash && prior.h !== sk.contentHash;
    await db.insert(agentSkills).values({
      id, machineId, tool: sk.tool, name: sk.name, path: sk.path,
      hasSkillMd: sk.hasSkillMd, kind: sk.kind, description: sk.description,
      contentHash: sk.contentHash,
    }).onConflictDoUpdate({
      target: agentSkills.id,
      set: {
        lastSeenAt: sql`now()`, name: sk.name, contentHash: sk.contentHash,
        ...(drifted ? { prevContentHash: prior!.h } : {}),
      },
    });
    stats.skills++;
  }

  for (const bu of batch.browserUse ?? []) {
    const { browserUsage } = await import('./schema11.js');
    for (const d of bu.domains) {
      const id = hashId('bu', machineId, bu.browser, d.domain);
      await db.insert(browserUsage).values({
        id, machineId, browser: bu.browser, domain: d.domain,
        visits: d.visits, firstDay: d.firstDay, lastDay: d.lastDay, source: bu.source,
      }).onConflictDoUpdate({
        target: browserUsage.id,
        set: {
          lastSeenAt: sql`now()`, visits: d.visits, lastDay: d.lastDay,
          firstDay: sql`LEAST(${browserUsage.firstDay}, ${d.firstDay})`,
        },
      });
    }
  }

  for (const au of batch.assistantUse ?? []) {
    const { assistantUsage } = await import('./schema11.js');
    for (const b of au.bundles) {
      const id = hashId('au', machineId, b.bundleId);
      await db.insert(assistantUsage).values({
        id, machineId, bundleId: b.bundleId, uses: b.uses,
        firstDay: b.firstDay, lastDay: b.lastDay, source: au.source,
      }).onConflictDoUpdate({
        target: assistantUsage.id,
        set: {
          lastSeenAt: sql`now()`, uses: b.uses, lastDay: b.lastDay,
          firstDay: sql`LEAST(${assistantUsage.firstDay}, ${b.firstDay})`,
        },
      });
    }
  }

  for (const a of batch.appAccounts ?? []) {
    const { appAccounts } = await import('./schema8.js');
    const id = hashId('acct', machineId, a.app, a.accountEmail);
    await db.insert(appAccounts).values({
      id, machineId, app: a.app, accountEmail: a.accountEmail,
      plan: a.plan, orgId: a.orgId, source: a.source,
    }).onConflictDoUpdate({
      target: appAccounts.id,
      set: { lastSeenAt: sql`now()`, plan: a.plan },
    });
  }

  return stats;
}

async function persistSession(db: Db, s: Session): Promise<ActionEvent[]> {
  const a = s.attribution;
  // Merge semantics: widen the window, never shrink counters.
  await db.insert(sessions).values({
    id: s.sessionId, externalSessionId: s.externalSessionId,
    toolSlug: a.toolSlug, agentId: a.agentId, userEmail: a.userEmail,
    machineId: a.machineId, hostname: a.hostname,
    startedAt: new Date(s.startedAt), endedAt: s.endedAt ? new Date(s.endedAt) : null,
    repoRemote: s.repoRemote, gitBranch: s.gitBranch,
    parentSessionId: s.parentSessionId, sessionTreeId: s.sessionTreeId,
    subAgentId: s.subAgentId, tags: s.tags,
  }).onConflictDoUpdate({
    target: sessions.id,
    set: {
      startedAt: sql`LEAST(${sessions.startedAt}, EXCLUDED.started_at)`,
      endedAt: sql`GREATEST(COALESCE(${sessions.endedAt}, EXCLUDED.ended_at), COALESCE(EXCLUDED.ended_at, ${sessions.endedAt}))`,
      lastSeenAt: sql`now()`,
      repoRemote: sql`COALESCE(EXCLUDED.repo_remote, ${sessions.repoRemote})`,
      parentSessionId: sql`COALESCE(EXCLUDED.parent_session_id, ${sessions.parentSessionId})`,
      sessionTreeId: sql`COALESCE(EXCLUDED.session_tree_id, ${sessions.sessionTreeId})`,
      subAgentId: sql`COALESCE(EXCLUDED.sub_agent_id, ${sessions.subAgentId})`,
    },
  });

  for (const t of s.turns) {
    const id = hashId('turn', s.sessionId, t.turnId);
    await db.insert(turns).values({
      id, sessionId: s.sessionId, externalTurnId: t.turnId,
      ts: new Date(t.ts), modelProvider: t.modelProvider, modelSlug: t.modelSlug,
      inputTokens: t.inputTokens, outputTokens: t.outputTokens,
      cacheReadTokens: t.cacheReadTokens, cacheWriteTokens: t.cacheWriteTokens,
      toolCallCount: t.toolCallCount,
    }).onConflictDoUpdate({
      target: turns.id,
      set: {
        inputTokens: sql`GREATEST(${turns.inputTokens}, EXCLUDED.input_tokens)`,
        outputTokens: sql`GREATEST(${turns.outputTokens}, EXCLUDED.output_tokens)`,
        cacheReadTokens: sql`GREATEST(${turns.cacheReadTokens}, EXCLUDED.cache_read_tokens)`,
        cacheWriteTokens: sql`GREATEST(${turns.cacheWriteTokens}, EXCLUDED.cache_write_tokens)`,
      },
    });
  }

  if (s.actions.length > 0) {
    const inserted = await db.insert(actionEvents).values(
      s.actions.map((ev) => ({
        id: ev.eventId, sessionId: s.sessionId, turnId: ev.turnId,
        seq: ev.seq, ts: new Date(ev.ts), toolName: ev.toolName,
        kind: ev.kind, toolClass: ev.toolClass, input: ev.input,
        targetHost: ev.targetHost, targetPath: ev.targetPath,
        riskSignals: ev.riskSignals,
        eventType: ev.eventType, toolCallId: ev.toolCallId,
        subAgentId: ev.subAgentId, sourceType: ev.sourceType,
        sourcePath: ev.sourceRef?.sourcePath,
        sourceRecordIndex: ev.sourceRef?.recordIndex,
        sourceRecordSha256: ev.sourceRef?.recordSha256,
        confidence: ev.confidence, commandDialect: ev.commandDialect,
        decision: ev.decision, exitCode: ev.exitCode,
        durationMs: ev.durationMs, diffSha256: ev.diffSha256,
        diffBytes: ev.diffBytes, userEmail: a.userEmail,
        machineId: a.machineId, agentId: a.agentId,
      })),
    ).onConflictDoNothing().returning({ id: actionEvents.id });
    const insertedIds = new Set(inserted.map((row) => row.id));
    return s.actions.filter((ev) => insertedIds.has(ev.eventId));
  }
  return [];
}

export async function persistCheckin(db: Db, ck: Checkin): Promise<void> {
  await db.insert(machines).values({
    machineId: ck.machineId, hostname: ck.hostname, userEmail: ck.userEmail,
    intervalMinutes: ck.intervalMinutes, lastCheckin: new Date(ck.pushedAt),
    batchesAcked: ck.batchesAcked, sessionsShipped: ck.sessionsShipped,
    durationMs: ck.durationMs, sourceErrors: ck.sourceErrors ?? [],
    sourcesPresent: ck.sourcesPresent,
  }).onConflictDoUpdate({
    target: machines.machineId,
    set: {
      hostname: ck.hostname, userEmail: ck.userEmail,
      intervalMinutes: ck.intervalMinutes, lastCheckin: new Date(ck.pushedAt),
      batchesAcked: ck.batchesAcked, sessionsShipped: ck.sessionsShipped,
      durationMs: ck.durationMs, sourceErrors: ck.sourceErrors ?? [],
      sourcesPresent: ck.sourcesPresent,
    },
  });
  if (ck.coverage && ck.coverage.length > 0) {
    const reportedAt = new Date(ck.pushedAt);
    for (const item of ck.coverage) {
      const lastObserved = item.lastObservedAt ? new Date(item.lastObservedAt) : null;
      const values = {
        machineId: ck.machineId,
        agent: item.agent.slice(0, 100),
        detected: item.detected,
        sessions: item.sessions,
        events: item.events,
        lastObservedAt: lastObserved,
        hookInstalled: item.hookInstalled,
        diagnostics: (item.diagnostics ?? []).slice(0, 20).map((d) => ({
          kind: d.kind.slice(0, 64),
          count: d.count,
          ...(d.message ? { message: d.message.slice(0, 200) } : {}),
        })),
        reportedAt,
      };
      await db.insert(machineCoverage).values(values).onConflictDoUpdate({
        target: [machineCoverage.machineId, machineCoverage.agent],
        set: {
          detected: values.detected,
          sessions: values.sessions,
          events: values.events,
          lastObservedAt: values.lastObservedAt,
          hookInstalled: values.hookInstalled,
          diagnostics: values.diagnostics,
          reportedAt,
        },
      });
    }
    const reportedAgents = [...new Set(ck.coverage.map((item) => item.agent.slice(0, 100)))];
    await db.delete(machineCoverage).where(and(
      eq(machineCoverage.machineId, ck.machineId),
      notInArray(machineCoverage.agent, reportedAgents),
    ));
  }
}
