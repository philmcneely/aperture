/** Derived indicators: normalization/privacy, persistence/dedup, API/export scoping. */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { persistBatch } from '../src/db/persist.js';
import { indicators } from '../src/db/schema13.js';
import { sessions, actionEvents } from '../src/db/schema.js';
import { indicatorRoutes } from '../src/indicators/api.js';
import { exportRoutes } from '../src/api/export.js';
import { extractActionIndicators, extractIndicatorsFromText } from '../src/indicators/extract.js';
import type { IngestBatch, Session, ActionEvent } from '../src/schema/events.js';
import type { Principal } from '../src/auth/auth.js';

describe('indicator extraction (pure)', () => {
  it('normalizes/defangs and suppresses private/loopback/query/userinfo noise', () => {
    const hash = 'a'.repeat(64);
    const text = `curl https://alice:hunter2@Evil.Example.COM:443/path/secret?token=SUPERSECRET#frag ` +
      `mail Alice@Example.COM host 8.8.8.8 v6 2001:4860:4860::8888 hash ${hash} ` +
      'loop http://127.0.0.1/admin private http://10.0.0.5/x http://192.168.1.4 http://172.16.0.9 local http://printer.local/x';
    const values = extractIndicatorsFromText(text);
    const keys = values.map((v) => `${v.type}|${v.value}`);
    expect(new Set(keys)).toEqual(new Set([
      'url|hxxps://evil[.]example[.]com/path/secret',
      'domain|evil[.]example[.]com',
      'email|alice[@]example[.]com',
      'domain|example[.]com',
      'hash|' + hash,
      'ipv4|8[.]8[.]8[.]8',
      'ipv6|2001:4860:4860::8888',
    ]));
    expect(keys).toHaveLength(7);
    for (const key of keys) {
      expect(key).not.toContain('hunter2');
      expect(key).not.toContain('SUPERSECRET');
      expect(key).not.toContain('127.0.0.1');
      expect(key).not.toContain('10.0.0.5');
      expect(key).not.toContain('192.168.1.4');
      expect(key).not.toContain('172.16.0.9');
      expect(key).not.toContain('printer.local');
    }
    // Dedupe repeated values across fields in one action.
    const action = extractActionIndicators({ input: 'same-domain.com', targetHost: 'same-domain.com', diffSha256: 'b'.repeat(40) });
    expect(action).toEqual([
      { type: 'domain', value: 'same-domain[.]com' },
      { type: 'hash', value: 'b'.repeat(40) },
    ]);
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('indicator persistence, API, export and viewer scoping', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_indicators_${process.pid}`;
  const viewerEmail = `ind-viewer-${process.pid}@example.com`;
  const otherEmail = `ind-other-${process.pid}@example.com`;
  const pidHex = process.pid.toString(16).padStart(8, '0');
  const sessionId = (prefix: string): string => `sess_${pidHex}${prefix.repeat(24)}`;
  const eventId = (n: number): string => `evt_${pidHex}${n.toString(16).padStart(24, '0')}`;
  const viewer: Principal = { userId: 'v', email: viewerEmail, role: 'viewer' };
  const analyst: Principal = { userId: 'a', email: `analyst-${process.pid}@example.com`, role: 'analyst' };
  const auth = async (h: string): Promise<Principal | null> =>
    h === 'Bearer viewer' ? viewer : h === 'Bearer analyst' ? analyst : null;

  const attr = (email: string): IngestBatch['attribution'] => ({
    userEmail: email, machineId: machine, hostname: 'ind-host', agentId: 'claude-code:default', toolSlug: 'claude-code',
  });
  const action = (session: Session, n: number, ts: string, input: string, host?: string): ActionEvent => ({
    eventId: eventId(n),
    sessionId: session.sessionId,
    seq: n,
    ts,
    toolName: 'Bash',
    kind: 'bash',
    toolClass: 'write',
    input,
    targetHost: host,
    eventType: 'command.exec',
    sourceType: 'artifact',
    confidence: 'high',
  });

  const viewerSessionId = sessionId('a');
  const otherSessionId = sessionId('b');
  const viewerBatch: IngestBatch = {
    batchId: `batch_ind_${process.pid}_1`,
    schemaVersion: 2,
    attribution: attr(viewerEmail),
    pushedAt: '2026-12-20T10:01:00Z',
    sessions: [
      {
        sessionId: viewerSessionId, externalSessionId: 'ind-viewer-session',
        attribution: attr(viewerEmail), startedAt: '2026-12-20T10:00:00Z', turns: [],
        actions: [
          ...Array.from({ length: 6 }, (_, i) => {
            const s: Session = { sessionId: viewerSessionId, externalSessionId: 'ind-viewer-session', attribution: attr(viewerEmail), startedAt: '2026-12-20T10:00:00Z', turns: [], actions: [] };
            return action(s, i + 1, `2026-12-20T10:00:0${i + 1}Z`, 'curl https://user:pw@Sub.Example.COM:443/a?token=secret');
          }),
          action({ sessionId: viewerSessionId, externalSessionId: 'ind-viewer-session', attribution: attr(viewerEmail), startedAt: '2026-12-20T10:00:00Z', turns: [], actions: [] },
            7, '2026-12-20T10:00:07Z', 'Alice@Example.COM 8.8.8.8 ' + 'c'.repeat(64)),
          action({ sessionId: viewerSessionId, externalSessionId: 'ind-viewer-session', attribution: attr(viewerEmail), startedAt: '2026-12-20T10:00:00Z', turns: [], actions: [] },
            8, '2026-12-20T10:00:08Z', 'http://127.0.0.1/local http://10.0.0.9/private'),
        ],
      },
      {
        sessionId: otherSessionId, externalSessionId: 'ind-other-session',
        attribution: attr(otherEmail), startedAt: '2026-12-20T10:00:00Z', turns: [],
        actions: [
          action({ sessionId: otherSessionId, externalSessionId: 'ind-other-session', attribution: attr(otherEmail), startedAt: '2026-12-20T10:00:00Z', turns: [], actions: [] },
            9, '2026-12-20T10:00:09Z', 'https://other.example.org/x'),
        ],
      },
    ],
  };

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(indicators).where(eq(indicators.machineId, machine));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
  }, 30_000);

  afterAll(async () => {
    await db.delete(indicators).where(eq(indicators.machineId, machine));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    await close?.();
  });

  it('persists deduped indicators with counts, bounds and replay safety', async () => {
    await persistBatch(db, viewerBatch);
    const rows = await db.select().from(indicators).where(eq(indicators.machineId, machine));
    const byKey = new Map(rows.map((r) => [`${r.ownerEmail}|${r.type}|${r.value}`, r]));
    const urlRow = byKey.get(`${viewerEmail}|url|hxxps://sub[.]example[.]com/a`);
    expect(urlRow).toBeDefined();
    expect(urlRow!.count).toBe(6);
    expect(urlRow!.samplePivots).toHaveLength(5);
    expect(urlRow!.firstSeenAt.toISOString()).toBe('2026-12-20T10:00:01.000Z');
    expect(urlRow!.lastSeenAt.toISOString()).toBe('2026-12-20T10:00:06.000Z');
    expect(urlRow!.samplePivots[0]?.eventId).toBe(eventId(1));
    expect(byKey.get(`${viewerEmail}|domain|sub[.]example[.]com`)?.count).toBe(6);
    expect(byKey.get(`${viewerEmail}|email|alice[@]example[.]com`)?.count).toBe(1);
    expect(byKey.get(`${viewerEmail}|ipv4|8[.]8[.]8[.]8`)?.count).toBe(1);
    expect(byKey.get(`${viewerEmail}|hash|${'c'.repeat(64)}`)?.count).toBe(1);
    expect(byKey.get(`${otherEmail}|domain|other[.]example[.]org`)?.count).toBe(1);
    const serialized = JSON.stringify(rows);
    expect(serialized).not.toContain('secret');
    expect(serialized).not.toContain('user:pw');
    expect(serialized).not.toContain('127.0.0.1');
    expect(serialized).not.toContain('10.0.0.9');

    // A new batch id replaying the same action event ids must not inflate counts.
    const replay = await persistBatch(db, { ...viewerBatch, batchId: `batch_ind_${process.pid}_replay` });
    expect(replay.indicators).toBe(0);
    const after = await db.select().from(indicators).where(eq(indicators.machineId, machine));
    const urlAfter = after.find((r) => r.id === urlRow!.id);
    expect(urlAfter?.count).toBe(6);
  }, 30_000);

  it('API filters, paginates and row-scopes viewers', async () => {
    const app = indicatorRoutes({ db, authenticate: auth });
    expect((await app.request('/api/v1/indicators')).status).toBe(401);
    const vh = { Authorization: 'Bearer viewer' };
    const ah = { Authorization: 'Bearer analyst' };
    const viewerRes = await app.request(`/api/v1/indicators?machine=${machine}&user=${encodeURIComponent(otherEmail)}`, { headers: vh });
    expect(viewerRes.status).toBe(200);
    const viewerBody = (await viewerRes.json()) as { indicators: { ownerEmail: string }[] };
    expect(viewerBody.indicators.length).toBeGreaterThan(0);
    expect(viewerBody.indicators.every((r) => r.ownerEmail === viewerEmail)).toBe(true);

    const analystBody = (await (await app.request(`/api/v1/indicators?machine=${machine}`, { headers: ah })).json()) as { indicators: { ownerEmail: string }[] };
    expect(analystBody.indicators.some((r) => r.ownerEmail === otherEmail)).toBe(true);

    const filtered = (await (await app.request(`/api/v1/indicators?type=domain&value=sub%5B.%5Dexample&session=${viewerSessionId}`, { headers: ah })).json()) as { indicators: { value: string }[] };
    expect(filtered.indicators.some((r) => r.value === 'sub[.]example[.]com')).toBe(true);

    const p1 = (await (await app.request(`/api/v1/indicators?machine=${machine}&limit=1`, { headers: ah })).json()) as { indicators: { id: string }[]; nextCursor?: string };
    expect(p1.indicators).toHaveLength(1);
    expect(p1.nextCursor).toBeDefined();
    const p2 = (await (await app.request(`/api/v1/indicators?machine=${machine}&limit=1&after=${encodeURIComponent(p1.nextCursor!)}`, { headers: ah })).json()) as { indicators: { id: string }[] };
    expect(p2.indicators[0]?.id).not.toBe(p1.indicators[0]?.id);
    expect((await app.request('/api/v1/indicators?type=bad', { headers: ah })).status).toBe(422);
  }, 30_000);

  it('export dataset exists and is viewer row-scoped', async () => {
    const app = exportRoutes({ db, authenticate: auth });
    const list = (await (await app.request('/api/v1/export', { headers: { Authorization: 'Bearer analyst' } })).json()) as { datasets: { name: string; columns: string[] }[] };
    const ds = list.datasets.find((d) => d.name === 'indicators');
    expect(ds).toBeDefined();
    expect(ds!.columns).toEqual(expect.arrayContaining(['type', 'value', 'count', 'samplePivots', 'ownerEmail']));

    const res = await app.request('/api/v1/export/indicators?format=json', { headers: { Authorization: 'Bearer viewer' } });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { rows: { ownerEmail: string; value: string }[] };
    expect(body.rows.length).toBeGreaterThan(0);
    expect(body.rows.every((r) => r.ownerEmail === viewerEmail)).toBe(true);
    expect(JSON.stringify(body.rows)).not.toContain('secret');
    const csv = await app.request('/api/v1/export/indicators?format=csv', { headers: { Authorization: 'Bearer viewer' } });
    expect(csv.status).toBe(200);
    expect(await csv.text()).toContain('samplePivots');
  }, 30_000);
});
