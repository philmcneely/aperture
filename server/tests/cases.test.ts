/** Investigation cases: scoped creation, investigation view, signed export, RBAC. */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { eq } from 'drizzle-orm';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { sessions, actionEvents } from '../src/db/schema.js';
import { findings } from '../src/db/schema2.js';
import { indicators } from '../src/db/schema13.js';
import { cases } from '../src/db/schema14.js';
import { persistBatch } from '../src/db/persist.js';
import { casesRoutes } from '../src/cases/api.js';
import { verify } from '../src/crypto/sign.js';
import type { IngestBatch, Session, ActionEvent } from '../src/schema/events.js';
import type { Principal } from '../src/auth/auth.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const SEED = Uint8Array.from({ length: 32 }, (_, i) => i + 1);

function sha512Base64(data: Uint8Array): string {
  return createHash('sha512').update(data).digest('hex');
}

function parseTar(data: Buffer): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  let offset = 0;
  while (offset + 512 <= data.length) {
    const header = data.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const name = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const sizeField = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    const size = parseInt(sizeField, 8);
    offset += 512;
    out.set(name, Buffer.from(data.subarray(offset, offset + size)));
    offset += Math.ceil(size / 512) * 512;
  }
  return out;
}

describe.skipIf(!url)('server investigation cases', () => {
  let db: Db;
  let close: () => Promise<void>;
  const pid = process.pid;
  const machine = `m_cases_${pid}`;
  const viewerEmail = `case-viewer-${pid}@example.com`;
  const otherEmail = `case-other-${pid}@example.com`;
  const analystEmail = `case-analyst-${pid}@example.com`;
  const viewer: Principal = { userId: 'v', email: viewerEmail, role: 'viewer' };
  const analyst: Principal = { userId: 'a', email: analystEmail, role: 'analyst' };
  const sensor: Principal = { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' };
  const auth = async (h: string): Promise<Principal | null> =>
    h === 'Bearer viewer' ? viewer : h === 'Bearer analyst' ? analyst : h === 'Bearer sensor' ? sensor : null;
  const pidHex = pid.toString(16).padStart(8, '0');
  const mainSession = `sess_${pidHex}${'1'.repeat(24)}`;
  const childSession = `sess_${pidHex}${'2'.repeat(24)}`;
  const otherSession = `sess_${pidHex}${'3'.repeat(24)}`;
  const eventId = (n: number): string => `evt_${pidHex}${n.toString(16).padStart(24, '0')}`;
  const findingId = `finding_case_${pid}`;
  const caseIds = [`case-test-${pid}-main`, `case-test-${pid}-other`, `case-test-${pid}-filters`];

  const attr = (email: string, tool = 'claude-code') => ({
    userEmail: email, machineId: machine, hostname: 'case-host', agentId: `${tool}:default`, toolSlug: tool,
  });
  const action = (sessionId: string, seq: number, n: number, ts: string, overrides: Partial<ActionEvent>): ActionEvent => ({
    eventId: eventId(n), sessionId, seq, ts,
    toolName: 'Bash', kind: 'bash', toolClass: 'write', eventType: 'command.exec',
    sourceType: 'artifact', confidence: 'high', ...overrides,
  });

  function fixtureBatch(): IngestBatch {
    const sal = attr(viewerEmail);
    const main: Session = {
      sessionId: mainSession, externalSessionId: 'case-main', attribution: sal,
      startedAt: '2026-12-20T10:00:00Z', endedAt: '2026-12-20T10:00:10Z',
      sessionTreeId: 'tree_cases', subAgentId: 'main', turns: [],
      actions: [
        action(mainSession, 0, 1, '2026-12-20T10:00:01Z', {
          toolCallId: 'call_case_1', input: 'curl https://example.com/path',
          sourceRef: { sourcePath: '/case/session.jsonl', recordIndex: 3, recordSha256: 'a'.repeat(64) },
        }),
        action(mainSession, 1, 2, '2026-12-20T10:00:02Z', {
          eventType: 'command.result', toolCallId: 'call_case_1', exitCode: 0, durationMs: 120,
        }),
        action(mainSession, 2, 3, '2026-12-20T10:00:03Z', {
          eventType: 'permission.denied', toolCallId: 'call_case_1', decision: 'deny',
        }),
      ],
    };
    const child: Session = {
      sessionId: childSession, externalSessionId: 'case-child', attribution: sal,
      startedAt: '2026-12-20T10:00:04Z', endedAt: '2026-12-20T10:00:06Z',
      parentSessionId: mainSession, sessionTreeId: 'tree_cases', subAgentId: 'worker', turns: [],
      actions: [
        action(childSession, 0, 4, '2026-12-20T10:00:05Z', {
          input: '8.8.8.8 status', toolCallId: 'call_case_2',
        }),
      ],
    };
    const other: Session = {
      sessionId: otherSession, externalSessionId: 'case-other', attribution: attr(otherEmail, 'codex'),
      startedAt: '2026-12-20T11:00:00Z', turns: [],
      actions: [
        action(otherSession, 0, 5, '2026-12-20T11:00:01Z', {
          input: 'curl https://other.example.org/x',
        }),
      ],
    };
    return {
      batchId: `batch_cases_${pid}`, schemaVersion: 2,
      attribution: attr(viewerEmail), pushedAt: '2026-12-20T10:01:00Z',
      sessions: [main, child, other],
    };
  }

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    for (const id of caseIds) await db.delete(cases).where(eq(cases.id, id));
    await db.delete(indicators).where(eq(indicators.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    await persistBatch(db, fixtureBatch());
    await db.insert(findings).values({
      id: findingId, rule: 'case_fixture', severity: 'high', anchor: 'case_anchor',
      machineId: machine, agentId: 'claude-code:default', ownerEmail: viewerEmail,
      title: 'Case fixture finding', evidence: { sessionId: mainSession }, status: 'open',
    });
    await db.insert(findings).values({
      id: `${findingId}_outside`, rule: 'trifecta_session', severity: 'high', anchor: 'sess_outside',
      machineId: machine, ownerEmail: viewerEmail, title: 'Outside this case',
      evidence: { sessionId: 'sess_outside', matchedEvents: { untrusted_content: eventId(5) } },
    });
  }, 30_000);

  afterAll(async () => {
    for (const id of caseIds) await db.delete(cases).where(eq(cases.id, id));
    await db.delete(indicators).where(eq(indicators.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    await close?.();
  });

  it('creates scoped cases with analyst+ RBAC and resolves filters', async () => {
    const app = casesRoutes({ db, authenticate: auth, signingSeed: SEED });
    const ah = { Authorization: 'Bearer analyst', 'Content-Type': 'application/json' };
    // Viewer and sensor tokens cannot create cases.
    expect((await app.request('/api/v1/cases', {
      method: 'POST', headers: { Authorization: 'Bearer viewer', 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'no', sessionIds: [mainSession] }),
    })).status).toBe(403);
    expect((await app.request('/api/v1/cases', {
      method: 'POST', headers: { Authorization: 'Bearer sensor', 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'no', sessionIds: [mainSession] }),
    })).status).toBe(403);
    // Validation: scope required; missing session fails; mixed sessionIds+filters fails.
    expect((await app.request('/api/v1/cases', {
      method: 'POST', headers: ah, body: JSON.stringify({ title: 'bad' }),
    })).status).toBe(422);
    expect((await app.request('/api/v1/cases', {
      method: 'POST', headers: ah, body: JSON.stringify({ title: 'bad', sessionIds: ['sess_missing'] }),
    })).status).toBe(422);
    expect((await app.request('/api/v1/cases', {
      method: 'POST', headers: ah, body: JSON.stringify({ title: 'bad', sessionIds: [mainSession], machine }),
    })).status).toBe(422);

    const created = await app.request('/api/v1/cases', {
      method: 'POST', headers: ah,
      body: JSON.stringify({
        caseId: caseIds[0], title: 'Viewer incident', description: 'investigate',
        sessionIds: [mainSession, childSession],
      }),
    });
    expect(created.status).toBe(201);
    const body = (await created.json()) as { case: { id: string; ownerEmail: string; sessionCount: number; eventCount: number; indicatorCount: number; findingCount: number } };
    expect(body.case.id).toBe(caseIds[0]);
    expect(body.case.ownerEmail).toBe(viewerEmail);
    expect(body.case.sessionCount).toBe(2);
    expect(body.case.eventCount).toBe(4);
    expect(body.case.indicatorCount).toBeGreaterThanOrEqual(1);
    expect(body.case.findingCount).toBe(1);
    // Duplicate id conflict.
    expect((await app.request('/api/v1/cases', {
      method: 'POST', headers: ah,
      body: JSON.stringify({ caseId: caseIds[0], title: 'dup', sessionIds: [mainSession] }),
    })).status).toBe(409);
    // Filter-based creation for the other owner's session.
    const filtered = await app.request('/api/v1/cases', {
      method: 'POST', headers: ah,
      body: JSON.stringify({ caseId: caseIds[1], title: 'Other owner case', user: otherEmail }),
    });
    expect(filtered.status).toBe(201);
    const filteredBody = (await filtered.json()) as { case: { ownerEmail: string; sessionCount: number } };
    expect(filteredBody.case.ownerEmail).toBe(otherEmail);
    expect(filteredBody.case.sessionCount).toBe(1);
    // Machine/tool filter creation.
    const byMachine = await app.request('/api/v1/cases', {
      method: 'POST', headers: ah,
      body: JSON.stringify({ caseId: caseIds[2], title: 'Machine case', machine, tool: 'claude-code' }),
    });
    expect(byMachine.status).toBe(201);
  }, 30_000);

  it('lists scopes viewers and returns session tree/events/indicators/findings', async () => {
    const app = casesRoutes({ db, authenticate: auth, signingSeed: SEED });
    const vh = { Authorization: 'Bearer viewer' };
    const ah = { Authorization: 'Bearer analyst' };
    const vList = (await (await app.request(`/api/v1/cases?limit=50&user=${encodeURIComponent(otherEmail)}`, { headers: vh })).json()) as { cases: { id: string; ownerEmail: string }[] };
    expect(vList.cases.some((c) => c.id === caseIds[0])).toBe(true);
    expect(vList.cases.every((c) => c.ownerEmail === viewerEmail)).toBe(true);
    const aList = (await (await app.request('/api/v1/cases?limit=50', { headers: ah })).json()) as { cases: { id: string }[] };
    expect(aList.cases.some((c) => c.id === caseIds[1])).toBe(true);
    expect((await app.request(`/api/v1/cases/${caseIds[1]}`, { headers: vh })).status).toBe(404);
    expect((await app.request(`/api/v1/cases/${caseIds[1]}/events`, { headers: vh })).status).toBe(404);

    const detailRes = await app.request(`/api/v1/cases/${caseIds[0]}`, { headers: vh });
    expect(detailRes.status).toBe(200);
    const detail = (await detailRes.json()) as {
      case: { id: string };
      sessionTree: { sessionId: string; parentSessionId: string | null; actionCount: number; subAgentId: string | null }[];
      findings: { id: string }[];
      indicators: { value: string }[];
    };
    expect(detail.case.id).toBe(caseIds[0]);
    expect(detail.sessionTree).toHaveLength(2);
    const child = detail.sessionTree.find((s) => s.sessionId === childSession)!;
    expect(child.parentSessionId).toBe(mainSession);
    expect(child.subAgentId).toBe('worker');
    expect(child.actionCount).toBe(1);
    expect(detail.findings.some((f) => f.id === findingId)).toBe(true);
    expect(detail.findings.some((f) => f.id === `${findingId}_outside`)).toBe(false);
    expect(detail.indicators.some((i) => i.value === 'example[.]com' || i.value === 'hxxps://example[.]com/path')).toBe(true);

    const p1 = (await (await app.request(`/api/v1/cases/${caseIds[0]}/events?limit=2`, { headers: vh })).json()) as {
      events: { id: string; eventType: string; toolCallId: string; sourcePath: string | null; decision: string | null }[];
      nextCursor?: string;
    };
    expect(p1.events).toHaveLength(2);
    expect(p1.nextCursor).toBeDefined();
    expect(p1.events.some((e) => e.eventType === 'permission.denied' && e.decision === 'deny')).toBe(true);
    const p2 = (await (await app.request(`/api/v1/cases/${caseIds[0]}/events?limit=2&after=${encodeURIComponent(p1.nextCursor!)}`, { headers: vh })).json()) as { events: { id: string }[] };
    expect(p2.events.length).toBeGreaterThan(0);
    expect(p2.events[0]?.id).not.toBe(p1.events[0]?.id);
    const bySession = (await (await app.request(`/api/v1/cases/${caseIds[0]}/events?session=${childSession}`, { headers: vh })).json()) as { events: { sessionId: string }[] };
    expect(bySession.events.every((e) => e.sessionId === childSession)).toBe(true);
    const mainEvents = (await (await app.request(`/api/v1/cases/${caseIds[0]}/events?session=${mainSession}`, { headers: vh })).json()) as { events: { sourcePath: string | null }[] };
    expect(mainEvents.events.some((e) => e.sourcePath === '/case/session.jsonl')).toBe(true);
  }, 30_000);

  it('resolves a citation only within the requested case and session', async () => {
    const app = casesRoutes({ db, authenticate: auth, signingSeed: SEED });
    const get = (query: string, id = caseIds[0]) => app.request(`/api/v1/cases/${id}/events?${query}`, {
      headers: { Authorization: 'Bearer viewer' },
    });
    const match = await get(`session=${mainSession}&eventId=${eventId(1)}`);
    expect(await match.json()).toMatchObject({ events: [{ id: eventId(1), sessionId: mainSession }] });
    for (const n of [4, 5]) {
      expect(await (await get(`session=${mainSession}&eventId=${eventId(n)}`)).json()).toEqual({ events: [] });
    }
    expect((await get(`eventId=${eventId(1)}`)).status).toBe(422);
    expect((await get(`session=${mainSession}&eventId=bad`)).status).toBe(422);
    expect((await get(`session=${otherSession}&eventId=${eventId(5)}`)).status).toBe(422);
    expect((await get(`session=${otherSession}&eventId=${eventId(5)}`, caseIds[1])).status).toBe(404);
    const target = eq(actionEvents.id, eventId(1));
    try {
      for (const mismatch of [{ userEmail: otherEmail }, { userEmail: viewerEmail, machineId: 'other' }]) {
        await db.update(actionEvents).set(mismatch).where(target);
        expect(await (await get(`session=${mainSession}&eventId=${eventId(1)}`)).json()).toEqual({ events: [] });
      }
    } finally {
      await db.update(actionEvents).set({ userEmail: viewerEmail, machineId: machine }).where(target);
    }
  });

  it('exports signed metadata-only JSON and tar.gz bundles verifiable with ML-DSA-65', async () => {
    const app = casesRoutes({ db, authenticate: auth, signingSeed: SEED });
    const vh = { Authorization: 'Bearer viewer' };
    const res = await app.request(`/api/v1/cases/${caseIds[0]}/export?format=json`, { headers: vh });
    expect(res.status).toBe(200);
    const bundle = (await res.json()) as {
      format: string; caseId: string; signature: string; publicKey: string;
      manifest: { tool: string; evidenceMode: string; files: { path: string; kind: string; sha512: string; bytes: number; records?: number }[] };
      files: Record<string, string>;
    };
    expect(bundle.format).toBe('aperture-case-bundle-v1');
    expect(bundle.caseId).toBe(caseIds[0]);
    expect(bundle.manifest.tool).toBe('aperture-server');
    expect(bundle.manifest.evidenceMode).toBe('none');
    expect(bundle.manifest.files.some((f) => f.kind === 'evidence')).toBe(false);
    expect(bundle.files['case.json']).toBeDefined();
    expect(bundle.files['sessions.ndjson']).toBeDefined();
    expect(bundle.files['events.ndjson']).toBeDefined();
    expect(bundle.files['findings.ndjson']).toBeDefined();
    expect(bundle.files['indicators.ndjson']).toBeDefined();
    expect(bundle.files['audit.ndjson']).toBeDefined();
    expect(bundle.files['signing.pub']).toBeDefined();
    expect(bundle.files['manifest.json']).toBeDefined();
    expect(bundle.files['manifest.json.sig']).toBeDefined();
    // Never leak the signing seed, and evidence mode is metadata-only.
    const serialized = JSON.stringify(bundle);
    expect(serialized).not.toContain(Buffer.from(SEED).toString('base64'));
    const manifestBytes = Buffer.from(bundle.files['manifest.json']!, 'base64');
    const signature = Buffer.from(bundle.files['manifest.json.sig']!, 'base64');
    const publicKey = Buffer.from(bundle.files['signing.pub']!, 'base64');
    expect(publicKey.equals(Buffer.from(ml_dsa65.keygen(SEED).publicKey))).toBe(true);
    expect(verify(65, publicKey, new Uint8Array(manifestBytes), new Uint8Array(signature))).toBe(true);
    for (const entry of bundle.manifest.files) {
      const raw = Buffer.from(bundle.files[entry.path]!, 'base64');
      expect(raw.length).toBe(entry.bytes);
      expect(sha512Base64(raw)).toBe(entry.sha512);
    }
    // A viewer cannot export another owner's case.
    expect((await app.request(`/api/v1/cases/${caseIds[1]}/export?format=json`, { headers: vh })).status).toBe(404);

    const tarRes = await app.request(`/api/v1/cases/${caseIds[0]}/export?format=tar.gz`, { headers: vh });
    expect(tarRes.status).toBe(200);
    expect(tarRes.headers.get('content-type')).toContain('application/gzip');
    const files = parseTar(gunzipSync(Buffer.from(await tarRes.arrayBuffer())));
    for (const name of ['manifest.json', 'manifest.json.sig', 'signing.pub', 'case.json', 'sessions.ndjson', 'events.ndjson', 'findings.ndjson', 'indicators.ndjson', 'audit.ndjson']) {
      expect(files.has(name)).toBe(true);
    }
    const tarManifest = files.get('manifest.json')!;
    expect(verify(65, publicKey, new Uint8Array(tarManifest), new Uint8Array(files.get('manifest.json.sig')!))).toBe(true);
    const audit = files.get('audit.ndjson')!.toString('utf8');
    expect(audit).toContain('case.create');
    expect(audit).toContain('case.export');
    expect(audit).not.toContain(otherEmail);

    const row = (await db.select().from(cases).where(eq(cases.id, caseIds[0])))[0]!;
    expect(row.exportCount).toBe(2);
    expect(row.lastExportedAt).not.toBeNull();
  }, 30_000);

  it('imports signed portable bundles and rejects tampering or unauthorized callers', async () => {
    const app = casesRoutes({ db, authenticate: auth, signingSeed: SEED });
    const ah = { Authorization: 'Bearer analyst', 'Content-Type': 'application/json' };
    const exported = await app.request(`/api/v1/cases/${caseIds[2]}/export?format=json`, {
      headers: { Authorization: 'Bearer analyst' },
    });
    expect(exported.status).toBe(200);
    const bundle = (await exported.json()) as { files: Record<string, string> };
    // Create a fresh target by removing the exported case metadata row.
    await db.delete(cases).where(eq(cases.id, caseIds[2]));
    // Viewer cannot import.
    expect((await app.request('/api/v1/cases/import', {
      method: 'POST', headers: { Authorization: 'Bearer viewer', 'Content-Type': 'application/json' },
      body: JSON.stringify({ files: bundle.files }),
    })).status).toBe(403);
    // Tampered NDJSON fails digest/signature verification.
    const tampered = structuredClone(bundle);
    tampered.files['events.ndjson'] = Buffer.from('{}\n').toString('base64');
    expect((await app.request('/api/v1/cases/import', {
      method: 'POST', headers: ah, body: JSON.stringify({ files: tampered.files }),
    })).status).toBe(422);
    // Missing signature fails closed.
    const unsigned = structuredClone(bundle);
    delete unsigned.files['manifest.json.sig'];
    expect((await app.request('/api/v1/cases/import', {
      method: 'POST', headers: ah, body: JSON.stringify({ files: unsigned.files }),
    })).status).toBe(422);
    // Valid signed bundle imports into a case and keeps records queryable.
    const imported = await app.request('/api/v1/cases/import', {
      method: 'POST', headers: ah, body: JSON.stringify({ files: bundle.files }),
    });
    expect(imported.status).toBe(201);
    const body = (await imported.json()) as { case: { id: string; source: string; eventCount: number; sessionCount: number }; imported: { sessions: number; events: number } };
    expect(body.case.id).toBe(caseIds[2]);
    expect(body.case.source).toBe('imported');
    expect(body.imported.events).toBeGreaterThan(0);
    expect(body.case.sessionCount).toBeGreaterThan(0);
    const detail = await app.request(`/api/v1/cases/${caseIds[2]}/events?limit=5`, {
      headers: { Authorization: 'Bearer analyst' },
    });
    expect(detail.status).toBe(200);
    expect((await detail.json() as { events: unknown[] }).events.length).toBeGreaterThan(0);
    // Duplicate import conflicts.
    expect((await app.request('/api/v1/cases/import', {
      method: 'POST', headers: ah, body: JSON.stringify({ files: bundle.files }),
    })).status).toBe(409);
  }, 30_000);

  it('fails export closed without signing key and reports missing case', async () => {
    const app = casesRoutes({ db, authenticate: auth });
    expect((await app.request(`/api/v1/cases/${caseIds[0]}/export`, { headers: { Authorization: 'Bearer viewer' } })).status).toBe(503);
    expect((await app.request('/api/v1/cases/does-not-exist', { headers: { Authorization: 'Bearer analyst' } })).status).toBe(404);
    expect((await app.request(`/api/v1/cases/${caseIds[0]}/export?format=zip`, { headers: { Authorization: 'Bearer analyst' } })).status).toBe(503);
  }, 30_000);
});
