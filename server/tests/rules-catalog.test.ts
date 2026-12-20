/**
 * Signed rule catalog distribution: upload/validate, observe-only preview,
 * rollout, monotonic rollback, sensor fetch, RBAC, and audit logging.
 * Postgres tests use process-scoped fixture ids and cleanup before+after.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { ruleCatalogRoutes } from '../src/rules/api.js';
import { ruleCatalogBundles } from '../src/db/schema16.js';
import { auditLog } from '../src/db/schema2.js';
import { sessions, actionEvents } from '../src/db/schema.js';
import { persistBatch } from '../src/db/persist.js';
import { buildSignedRuleBundle, verifySignedRuleBundle, signingPublicKey } from '../src/rules/bundle.js';
import type { Rule } from '../src/rules/schema.js';
import type { IngestBatch } from '../src/schema/events.js';
import type { Principal } from '../src/auth/auth.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const SEED = Uint8Array.from({ length: 32 }, (_, i) => i + 7);
const parity = JSON.parse(
  readFileSync(join(import.meta.dirname, '../../contract/rules/parity.json'), 'utf8'),
) as { rules: Rule[] };

describe.skipIf(!url)('rule catalog distribution', () => {
  let db: Db;
  let close: () => Promise<void>;
  const pid = process.pid;
  const adminEmail = `rules-admin-${pid}@example.com`;
  const analystEmail = `rules-analyst-${pid}@example.com`;
  const viewerEmail = `rules-viewer-${pid}@example.com`;
  const admin: Principal = { userId: 'admin', email: adminEmail, role: 'admin' };
  const analyst: Principal = { userId: 'analyst', email: analystEmail, role: 'analyst' };
  const viewer: Principal = { userId: 'viewer', email: viewerEmail, role: 'viewer' };
  const sensor: Principal = { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' };
  const auth = async (h: string): Promise<Principal | null> =>
    h === 'Bearer admin' ? admin
      : h === 'Bearer analyst' ? analyst
        : h === 'Bearer viewer' ? viewer
          : h === 'Bearer sensor' ? sensor : null;
  const machine = `m_rules_${pid}`;
  const sessionId = `sess_rules_${pid.toString(16).padStart(8, '0')}${'a'.repeat(24)}`;

  const rulesV1: Rule[] = [
    {
      ...parity.rules[0]!,
      id: `acme.rules_v1_${pid}`,
      title: 'Rule catalog v1 destructive',
    },
    {
      schemaVersion: 1, id: `acme.enforce_preview_${pid}`, version: '1.0',
      title: 'Enforce preview rule', description: 'Preview only', severity: 'high',
      tags: ['test'], enabled: true, enforce: true,
      match: { field: 'toolClass', op: 'eq', value: 'destructive' },
    },
  ];
  const rulesV2: Rule[] = [
    {
      ...rulesV1[0]!, version: '2.0', severity: 'high', title: 'Rule catalog v2 destructive',
    },
    {
      schemaVersion: 1, id: `acme.rules_v2_extra_${pid}`, version: '1.0',
      title: 'Extra v2 rule', severity: 'low', enabled: false, enforce: false,
      match: { field: 'toolClass', op: 'eq', value: 'read' },
    },
  ];

  function app(withSeed = true) {
    return ruleCatalogRoutes({ db, authenticate: auth, ...(withSeed ? { signingSeed: SEED } : {}) });
  }

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(ruleCatalogBundles);
    await db.delete(auditLog).where(eq(auditLog.target, `rules-audit-${pid}`));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    const batch: IngestBatch = {
      batchId: `batch_rules_${pid}`, schemaVersion: 2,
      attribution: { userEmail: analystEmail, machineId: machine, hostname: 'rules-host', agentId: 'claude-code:default', toolSlug: 'claude-code' },
      pushedAt: '2026-12-20T10:00:00Z',
      sessions: [{
        sessionId, externalSessionId: 'rules-session',
        attribution: { userEmail: analystEmail, machineId: machine, hostname: 'rules-host', agentId: 'claude-code:default', toolSlug: 'claude-code' },
        startedAt: '2026-12-20T10:00:00Z', endedAt: '2026-12-20T10:00:05Z', turns: [],
        actions: [
          {
            eventId: `evt_rules_${pid.toString(16).padStart(8, '0')}0000000000000001`, sessionId, seq: 0,
            ts: '2026-12-20T10:00:01Z', toolName: 'Bash', kind: 'bash', toolClass: 'destructive',
            input: 'rm -rf /tmp/build', eventType: 'command.exec', sourceType: 'artifact', confidence: 'high',
          },
          {
            eventId: `evt_rules_${pid.toString(16).padStart(8, '0')}0000000000000002`, sessionId, seq: 1,
            ts: '2026-12-20T10:00:02Z', toolName: 'Read', kind: 'read', toolClass: 'read',
            input: 'README.md', eventType: 'file.read', sourceType: 'artifact', confidence: 'high',
          },
        ],
      }],
    };
    await persistBatch(db, batch);
  }, 30_000);

  afterAll(async () => {
    await db.delete(ruleCatalogBundles);
    await db.delete(auditLog).where(eq(auditLog.target, `rules-audit-${pid}`));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    await close?.();
  });

  const jsonHeaders = (role: string): Record<string, string> => ({
    Authorization: `Bearer ${role}`, 'Content-Type': 'application/json',
  });

  it('validates, previews, stages, rolls out, rolls back, and audits changes', async () => {
    const a = app();
    // RBAC: viewer/analyst cannot see management or upload; sensor fetch works once active.
    expect((await a.request('/api/v1/rules/catalog', { headers: { Authorization: 'Bearer viewer' } })).status).toBe(403);
    expect((await a.request('/api/v1/rules/catalog', { headers: { Authorization: 'Bearer analyst' } })).status).toBe(200);
    expect((await a.request('/api/v1/rules/catalog/bundles', {
      method: 'POST', headers: jsonHeaders('analyst'), body: JSON.stringify({ rules: rulesV1 }),
    })).status).toBe(403);
    expect((await a.request('/api/v1/rules/catalog/bundles', {
      method: 'POST', headers: jsonHeaders('sensor'), body: JSON.stringify({ rules: rulesV1 }),
    })).status).toBe(403);
    // Upload fails closed without signing config.
    expect((await app(false).request('/api/v1/rules/catalog/bundles', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({ rules: rulesV1 }),
    })).status).toBe(503);
    // Empty catalog -> sensor fetch 404.
    expect((await a.request('/api/v1/rules/catalog/bundle', { headers: { Authorization: 'Bearer sensor' } })).status).toBe(404);

    // Validate unsigned rules.
    const validated = await a.request('/api/v1/rules/catalog/validate', {
      method: 'POST', headers: jsonHeaders('analyst'), body: JSON.stringify({ rules: rulesV1 }),
    });
    expect(validated.status).toBe(200);
    const vBody = (await validated.json()) as { valid: boolean; signatureValid: boolean; summary: { ruleCount: number; enforceCount: number }; diff: { added: string[] } };
    expect(vBody.valid).toBe(true);
    expect(vBody.signatureValid).toBe(false);
    expect(vBody.summary.ruleCount).toBe(2);
    expect(vBody.summary.enforceCount).toBe(1);
    expect(vBody.diff.added).toEqual([...rulesV1.map((r) => r.id)].sort());
    // Invalid rule set rejected.
    expect((await a.request('/api/v1/rules/catalog/validate', {
      method: 'POST', headers: jsonHeaders('analyst'), body: JSON.stringify({ rules: [rulesV1[0], rulesV1[0]] }),
    })).status).toBe(422);

    // Preview observes existing destructive event without mutating/enforcing.
    const previewRes = await a.request('/api/v1/rules/catalog/preview', {
      method: 'POST', headers: jsonHeaders('analyst'), body: JSON.stringify({ rules: rulesV1, sampleLimit: 500 }),
    });
    expect(previewRes.status).toBe(200);
    const preview = (await previewRes.json()) as {
      summary: { enforceCount: number };
      matches: { ruleId: string; matches: number; sessions: number; projectedEnforcementMatches: number }[];
      enforcementProjection: { mode: string; enforceRuleMatches: number };
      sample: { eventsEvaluated: number };
    };
    expect(preview.summary.enforceCount).toBe(1);
    expect(preview.enforcementProjection.mode).toBe('observe-preview');
    const enforceMatch = preview.matches.find((m) => m.ruleId === rulesV1[1]!.id)!;
    expect(enforceMatch.matches).toBeGreaterThanOrEqual(1);
    expect(enforceMatch.sessions).toBeGreaterThanOrEqual(1);
    expect(enforceMatch.projectedEnforcementMatches).toBe(enforceMatch.matches);
    expect(preview.enforcementProjection.enforceRuleMatches).toBeGreaterThanOrEqual(1);
    expect(preview.sample.eventsEvaluated).toBeGreaterThanOrEqual(1);
    expect((await a.request('/api/v1/rules/catalog', { headers: { Authorization: 'Bearer analyst' } })).status).toBe(200);

    // Stage two server-signed generations.
    const up1 = await a.request('/api/v1/rules/catalog/bundles', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({ rules: rulesV1, note: 'wave 1' }),
    });
    expect(up1.status).toBe(201);
    const b1 = (await up1.json()) as { bundle: { id: string; generation: number; status: string; digest: string; signature: string; ruleCount: number; enabledCount: number; enforceCount: number } };
    expect(b1.bundle.generation).toBe(1);
    expect(b1.bundle.status).toBe('staged');
    expect(b1.bundle.ruleCount).toBe(2);
    expect(b1.bundle.enabledCount).toBe(2);
    expect(b1.bundle.enforceCount).toBe(1);
    // Stale/explicit wrong generation rejected.
    expect((await a.request('/api/v1/rules/catalog/bundles', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({ rules: rulesV1, generation: 1 }),
    })).status).toBe(409);
    // Staging does not activate: sensor still sees no active bundle.
    expect((await a.request('/api/v1/rules/catalog/bundle', { headers: { Authorization: 'Bearer sensor' } })).status).toBe(404);
    // Historical dry-run accepts a staged bundle id without activating it.
    const dryStaged = await a.request('/api/v1/rules/catalog/dry-run', {
      method: 'POST', headers: jsonHeaders('analyst'),
      body: JSON.stringify({ bundleId: b1.bundle.id, filters: { machine }, limit: 10 }),
    });
    expect(dryStaged.status).toBe(200);
    const dryStagedBody = (await dryStaged.json()) as {
      valid: boolean; bundleId: string; sample: { eventsScanned: number };
      summary: { evaluatedCount: number; totalMatches: number };
    };
    expect(dryStagedBody.valid).toBe(true);
    expect(dryStagedBody.bundleId).toBe(b1.bundle.id);
    expect(dryStagedBody.sample.eventsScanned).toBeGreaterThanOrEqual(1);
    expect(dryStagedBody.summary.evaluatedCount).toBe(2);
    expect(dryStagedBody.summary.totalMatches).toBeGreaterThanOrEqual(1);

    // Externally signed upload verifies exact payload/signature.
    const signed2 = buildSignedRuleBundle(SEED, {
      generation: 2, createdAt: '2026-12-20T11:00:00Z', rules: rulesV2,
    });
    const validateSigned = await a.request('/api/v1/rules/catalog/validate', {
      method: 'POST', headers: jsonHeaders('analyst'), body: JSON.stringify({ bundle: signed2 }),
    });
    expect(validateSigned.status).toBe(200);
    expect(((await validateSigned.json()) as { signatureValid: boolean }).signatureValid).toBe(true);
    const tampered = structuredClone(signed2);
    tampered.rules[0]!.title = 'Tampered';
    expect((await a.request('/api/v1/rules/catalog/bundles', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({ bundle: tampered }),
    })).status).toBe(422);
    const up2 = await a.request('/api/v1/rules/catalog/bundles', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({ bundle: signed2, note: 'wave 2 signed' }),
    });
    expect(up2.status).toBe(201);
    const b2 = (await up2.json()) as { bundle: { id: string; generation: number; status: string } };
    expect(b2.bundle.generation).toBe(2);
    expect(b2.bundle.status).toBe('staged');

    // Preview a staged bundle by id.
    const stagedPreview = await a.request('/api/v1/rules/catalog/preview', {
      method: 'POST', headers: jsonHeaders('analyst'), body: JSON.stringify({ bundleId: b2.bundle.id }),
    });
    expect(stagedPreview.status).toBe(200);
    const sp = (await stagedPreview.json()) as { valid: boolean; diff: { added: string[]; removed: string[] }; enforcementProjection: { enforceEnabledRules: number } };
    expect(sp.valid).toBe(true);
    expect(sp.enforcementProjection.enforceEnabledRules).toBe(0);
    expect(sp.diff.added).toContain(rulesV2[1]!.id);

    // Rollout generation 1.
    const r1 = await a.request(`/api/v1/rules/catalog/bundles/${b1.bundle.id}/rollout`, {
      method: 'POST', headers: jsonHeaders('admin'),
    });
    expect(r1.status).toBe(200);
    expect(((await r1.json()) as { bundle: { status: string } }).bundle.status).toBe('active');
    const fetch1 = await a.request('/api/v1/rules/catalog/bundle', { headers: { Authorization: 'Bearer sensor' } });
    expect(fetch1.status).toBe(200);
    const fetched1 = await fetch1.json() as Parameters<typeof verifySignedRuleBundle>[0];
    const verified1 = verifySignedRuleBundle(fetched1, signingPublicKey(SEED));
    expect(verified1.generation).toBe(1);
    expect(verified1.rules).toHaveLength(2);
    // Re-rollout of active bundle rejected.
    expect((await a.request(`/api/v1/rules/catalog/bundles/${b1.bundle.id}/rollout`, {
      method: 'POST', headers: jsonHeaders('admin'),
    })).status).toBe(409);

    // Rollout generation 2.
    expect((await a.request(`/api/v1/rules/catalog/bundles/${b2.bundle.id}/rollout`, {
      method: 'POST', headers: jsonHeaders('admin'),
    })).status).toBe(200);
    const fetched2 = verifySignedRuleBundle(
      await (await a.request('/api/v1/rules/catalog/bundle', { headers: { Authorization: 'Bearer sensor' } })).json() as Parameters<typeof verifySignedRuleBundle>[0],
      signingPublicKey(SEED),
    );
    expect(fetched2.generation).toBe(2);

    // Rollback creates a NEW higher-generation signed bundle with previous rules.
    const rollback = await a.request('/api/v1/rules/catalog/rollback', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({ note: 'rollback v1' }),
    });
    expect(rollback.status).toBe(200);
    const rb = (await rollback.json()) as { bundle: { id: string; generation: number; status: string; rollbackOf: string; digest: string }; rolledBackTo: { id: string; generation: number } };
    expect(rb.bundle.generation).toBe(3);
    expect(rb.bundle.status).toBe('active');
    expect(rb.bundle.rollbackOf).toBe(b1.bundle.id);
    expect(rb.rolledBackTo.generation).toBe(1);
    const fetched3 = verifySignedRuleBundle(
      await (await a.request('/api/v1/rules/catalog/bundle', { headers: { Authorization: 'Bearer sensor' } })).json() as Parameters<typeof verifySignedRuleBundle>[0],
      signingPublicKey(SEED),
    );
    expect(fetched3.generation).toBe(3);
    expect(fetched3.rules.map((r) => r.id).sort()).toEqual(rulesV1.map((r) => r.id).sort());
    // Rollback to explicit target, missing target, and no seed.
    const rbExplicit = await a.request('/api/v1/rules/catalog/rollback', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({ to: b2.bundle.id }),
    });
    expect(rbExplicit.status).toBe(200);
    const rbExplicitBody = (await rbExplicit.json()) as { bundle: { id: string; generation: number; rollbackOf: string } };
    expect(rbExplicitBody.bundle).toMatchObject({ generation: 4, rollbackOf: b2.bundle.id });
    // Rolling back to the currently active bundle is a conflict.
    expect((await a.request('/api/v1/rules/catalog/rollback', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({ to: rbExplicitBody.bundle.id }),
    })).status).toBe(409);
    expect((await app(false).request('/api/v1/rules/catalog/rollback', {
      method: 'POST', headers: jsonHeaders('admin'), body: JSON.stringify({}),
    })).status).toBe(503);
    expect((await a.request('/api/v1/rules/catalog', { headers: { Authorization: 'Bearer viewer' } })).status).toBe(403);

    // Catalog list shows all generations, active=4; detail returns rules.
    const list = await (await a.request('/api/v1/rules/catalog', { headers: { Authorization: 'Bearer analyst' } })).json() as {
      active: { generation: number; status: string } | null;
      bundles: { generation: number; status: string }[];
      summary: { totalBundles: number; staged: number; activeGeneration: number };
    };
    expect(list.active?.generation).toBe(4);
    expect(list.summary.activeGeneration).toBe(4);
    expect(list.summary.totalBundles).toBe(4);
    const detail = await a.request(`/api/v1/rules/catalog/bundles/${rb.bundle.id}`, { headers: { Authorization: 'Bearer analyst' } });
    expect(detail.status).toBe(200);
    expect(((await detail.json()) as { rules: unknown[] }).rules).toHaveLength(2);
    expect((await a.request('/api/v1/rules/catalog/bundles/nope', { headers: { Authorization: 'Bearer analyst' } })).status).toBe(404);
    expect((await a.request(`/api/v1/rules/catalog/bundles/${b1.bundle.id}/rollout`, {
      method: 'POST', headers: jsonHeaders('viewer'),
    })).status).toBe(403);

    // Audit rows recorded for every upload/rollout/rollback.
    const actions = (await db.select().from(auditLog)).filter((r) => r.actor === adminEmail).map((r) => r.action);
    expect(actions.filter((x) => x === 'rules.upload')).toHaveLength(2);
    expect(actions.filter((x) => x === 'rules.rollout')).toHaveLength(2);
    expect(actions.filter((x) => x === 'rules.rollback')).toHaveLength(2);
  }, 30_000);
});
