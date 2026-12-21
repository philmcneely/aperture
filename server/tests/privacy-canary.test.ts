/**
 * Privacy canary: fake raw prompt/tool content and secrets must never
 * appear in server persistence, logs, APIs, exports, or default case
 * bundles. Exercises sealed ingest, rejected raw-secret evidence, OTLP
 * bodies, sealed capture, case export, registry/audit exports, and a
 * full public-schema database scan with process-scoped fixtures.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { eq, like, sql } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import {
  actionEvents, credentialFindings, ingestBatches, sessions, turns,
} from '../src/db/schema.js';
import { agents, findings, identityEdges } from '../src/db/schema2.js';
import { captureBlobs } from '../src/db/schema5.js';
import { indicators } from '../src/db/schema13.js';
import { cases } from '../src/db/schema14.js';
import { generateCaptureKey, seal } from '../src/crypto/seal.js';
import { persistBatch } from '../src/db/persist.js';
import { ingestRoutes } from '../src/api/ingest.js';
import { otlpRoutes } from '../src/api/otlp.js';
import { captureRoutes } from '../src/capture/api.js';
import { casesRoutes } from '../src/cases/api.js';
import { exportRoutes } from '../src/api/export.js';
import { auditRoutes } from '../src/audit/api.js';
import { browseRoutes } from '../src/api/browse.js';
import { indicatorRoutes } from '../src/indicators/api.js';
import { findingsRoutes } from '../src/findings/api.js';
import type { IngestBatch } from '../src/schema/events.js';
import type { Principal } from '../src/auth/auth.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('privacy canary: raw content never reaches server storage', () => {
  let db: Db;
  let close: () => Promise<void>;
  const pid = process.pid;
  const pidHex = pid.toString(16).padStart(8, '0');
  const canaryToken = randomBytes(6).toString('hex');
  const RAW_CANARY = `RAWCONTENT_CANARY_${pid}_${canaryToken}`;
  const SECRET_CANARY = `ghp_${randomBytes(18).toString('hex')}`;
  const machine = `m_privacy_${pid}`;
  const ownerEmail = `privacy-${pid}@example.com`;
  const sessionId = `sess_${pidHex}${'e'.repeat(24)}`;
  const event1 = `evt_${pidHex}${'1'.repeat(24)}`;
  const event2 = `evt_${pidHex}${'2'.repeat(24)}`;
  const batchId = `batch_privacy_${pid}`;
  const rejectedBatchId = `batch_privacy_rejected_${pid}`;
  const rejectedPromptBatchId = `batch_privacy_prompt_rejected_${pid}`;
  const caseId = `case-privacy-${pid}`;
  const otlpTenant = `privacyotlp${pid}`;
  const otlpMachine = `otlp:${otlpTenant}`;
  const CASE_SEED = Uint8Array.from({ length: 32 }, (_, i) => i + 11);
  const ingestKp = generateCaptureKey();
  const captureKp = generateCaptureKey();

  const analyst: Principal = { userId: 'privacy-analyst', email: 'privacy-analyst@example.com', role: 'analyst' };
  const owner: Principal = { userId: 'privacy-owner', email: ownerEmail, role: 'viewer' };
  const sensor: Principal = { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' };
  const auth = async (h: string): Promise<Principal | null> =>
    h === 'Bearer analyst' ? analyst : h === 'Bearer owner' ? owner : h === 'Bearer sensor' ? sensor : null;
  const analystHeaders = { Authorization: 'Bearer analyst' };

  const attribution = {
    userEmail: ownerEmail, machineId: machine, hostname: 'privacy-host',
    agentId: 'claude-code:default', toolSlug: 'claude-code',
  };

  function rawBatch(): IngestBatch {
    const batch = {
      batchId,
      schemaVersion: 2,
      attribution,
      pushedAt: '2026-12-20T10:01:00Z',
      rawTranscript: [RAW_CANARY, SECRET_CANARY],
      sessions: [{
        sessionId,
        externalSessionId: 'privacy-fixture-session',
        attribution,
        startedAt: '2026-12-20T10:00:00Z',
        endedAt: '2026-12-20T10:00:10Z',
        turns: [{ turnId: 'turn_privacy_1', ts: '2026-12-20T10:00:00Z', inputTokens: 10, outputTokens: 5 }],
        actions: [
          {
            eventId: event1, sessionId, seq: 0, ts: '2026-12-20T10:00:01Z',
            toolName: 'Read', kind: 'read', toolClass: 'read', input: 'cat README.md',
            eventType: 'file.read', sourceType: 'artifact', confidence: 'high',
          },
          {
            eventId: event2, sessionId, seq: 1, ts: '2026-12-20T10:00:02Z',
            toolName: 'Bash', kind: 'bash', toolClass: 'write', input: 'echo ok > /tmp/build.log',
            eventType: 'command.exec', sourceType: 'artifact', confidence: 'high',
          },
        ],
        promptSecrets: [{ pattern: 'test_key', redacted: 'sk-…masked' }],
        rawPrompt: `${RAW_CANARY} ${SECRET_CANARY}`,
        rawToolResult: `${RAW_CANARY} tool output ${SECRET_CANARY}`,
      }],
    };
    return batch as unknown as IngestBatch;
  }

  async function cleanup(): Promise<void> {
    await db.delete(captureBlobs).where(eq(captureBlobs.sessionId, sessionId));
    await db.delete(cases).where(eq(cases.id, caseId));
    await db.delete(credentialFindings).where(eq(credentialFindings.machineId, machine));
    await db.delete(indicators).where(eq(indicators.machineId, machine));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(turns).where(eq(turns.sessionId, sessionId));
    await db.delete(sessions).where(eq(sessions.id, sessionId));
    await db.delete(ingestBatches).where(eq(ingestBatches.batchId, batchId));
    await db.delete(ingestBatches).where(eq(ingestBatches.batchId, rejectedBatchId));
    await db.delete(ingestBatches).where(eq(ingestBatches.batchId, rejectedPromptBatchId));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, otlpMachine));
    const actorIds = (await db.select({ id: agents.id }).from(agents).where(eq(agents.machineId, otlpMachine))).map((a) => a.id);
    for (const id of actorIds) {
      await db.delete(identityEdges).where(like(identityEdges.fromId, id));
      await db.delete(identityEdges).where(like(identityEdges.toId, id));
    }
    await db.delete(agents).where(eq(agents.machineId, otlpMachine));
  }

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await cleanup();
  }, 30_000);

  afterAll(async () => {
    await cleanup();
    await close?.();
  });

  it('keeps raw prompt/tool/secret canaries out of DB, logs, APIs, exports, and metadata-only case bundles', async () => {
    const captureDir = mkdtempSync(join(tmpdir(), 'aperture-privacy-'));
    const logs: string[] = [];
    const outSpy = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown) => {
      logs.push(String(chunk));
      return true;
    }) as typeof process.stdout.write);
    const errSpy = vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
      logs.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);

    try {
      // 1. Sealed ingest with raw-content fields that the schema strips.
      const ingestApp = ingestRoutes({
        ingestPrivateSeed: ingestKp.privateSeed,
        tokens: new Set(['sensor-tok']),
        onBatch: async (b) => { await persistBatch(db, b); },
      });
      const sealed = seal(ingestKp.publicKey, new TextEncoder().encode(JSON.stringify(rawBatch())));
      const ingestRes = await ingestApp.request('/api/v1/ingest/batch', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer sensor-tok',
          'X-Aperture-Batch-Id': batchId,
          'Content-Type': 'application/octet-stream',
        },
        body: sealed,
      });
      expect(ingestRes.status).toBe(200);
      const ingestText = await ingestRes.text();
      expect(ingestText).not.toContain(RAW_CANARY);
      expect(ingestText).not.toContain(SECRET_CANARY);
      expect(await db.select().from(sessions).where(eq(sessions.id, sessionId))).toHaveLength(1);
      const creds = await db.select().from(credentialFindings).where(eq(credentialFindings.machineId, machine));
      expect(creds).toHaveLength(1);
      expect(creds[0]?.redacted).toBe('sk-…masked');

      // Unmasked raw credential evidence is rejected before any write/echo.
      const rejectedBatch = {
        batchId: rejectedBatchId,
        schemaVersion: 1,
        attribution,
        pushedAt: '2026-12-20T10:01:00Z',
        sessions: [],
        secretExposures: [{
          source: '/tmp/.env', pattern: 'github_pat',
          redacted: SECRET_CANARY, worldReadable: true,
        }],
      };
      const rejectedSealed = seal(ingestKp.publicKey, new TextEncoder().encode(JSON.stringify(rejectedBatch)));
      const rejectedRes = await ingestApp.request('/api/v1/ingest/batch', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer sensor-tok',
          'X-Aperture-Batch-Id': rejectedBatchId,
          'Content-Type': 'application/octet-stream',
        },
        body: rejectedSealed,
      });
      expect(rejectedRes.status).toBe(422);
      expect(await rejectedRes.text()).not.toContain(SECRET_CANARY);
      expect(await db.select().from(ingestBatches).where(eq(ingestBatches.batchId, rejectedBatchId))).toHaveLength(0);

      // Unmasked prompt-secret evidence is rejected the same way.
      const base = rawBatch();
      const rejectedPrompt = {
        ...base,
        batchId: rejectedPromptBatchId,
        sessions: base.sessions.map((s) => ({
          ...s,
          promptSecrets: [{ pattern: 'test_key', redacted: SECRET_CANARY }],
        })),
      };
      const rejectedPromptSealed = seal(ingestKp.publicKey, new TextEncoder().encode(JSON.stringify(rejectedPrompt)));
      const rejectedPromptRes = await ingestApp.request('/api/v1/ingest/batch', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer sensor-tok',
          'X-Aperture-Batch-Id': rejectedPromptBatchId,
          'Content-Type': 'application/octet-stream',
        },
        body: rejectedPromptSealed,
      });
      expect(rejectedPromptRes.status).toBe(422);
      expect(await rejectedPromptRes.text()).not.toContain(SECRET_CANARY);
      expect(await db.select().from(ingestBatches).where(eq(ingestBatches.batchId, rejectedPromptBatchId))).toHaveLength(0);

      // 2. Server OTLP/JSON accepts the log record but never stores its body.
      const otlpApp = otlpRoutes({ db, authenticate: auth });
      const otlpRes = await otlpApp.request('/api/v1/otlp/v1/logs', {
        method: 'POST',
        headers: { Authorization: 'Bearer sensor', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          resourceLogs: [{
            resource: { attributes: [{ key: 'aperture.tenant', value: { stringValue: otlpTenant } }] },
            scopeLogs: [{
              logRecords: [{
                body: { stringValue: `${RAW_CANARY} prompt body ${SECRET_CANARY}` },
                attributes: [
                  { key: 'aperture.actor.id', value: { stringValue: 'privacy-actor' } },
                  { key: 'aperture.event.kind', value: { stringValue: 'lifecycle' } },
                ],
              }],
            }],
          }],
        }),
      });
      expect(otlpRes.status).toBe(200);
      expect(await otlpRes.text()).not.toContain(RAW_CANARY);

      // 3. Sealed capture: plaintext only exists transiently in authorized retrieval.
      const captureApp = captureRoutes({
        db,
        cfg: { publicKey: captureKp.publicKey, keyId: 'privacy-key', dir: captureDir },
        authenticate: auth,
        retrievalSeed: captureKp.privateSeed,
      });
      const transcript = `user: debug ${RAW_CANARY}\nassistant: ${SECRET_CANARY}\n`;
      const sealedCapture = seal(captureKp.publicKey, new TextEncoder().encode(transcript));
      const capRes = await captureApp.request('/api/v1/capture', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer owner',
          'X-Aperture-Session-Id': sessionId,
          'X-Aperture-Capture-Kind': 'transcript',
        },
        body: sealedCapture,
      });
      expect(capRes.status).toBe(200);
      expect(await capRes.text()).not.toContain(RAW_CANARY);
      const blobFiles = readdirSync(captureDir);
      expect(blobFiles).toHaveLength(1);
      const storedBlob = readFileSync(join(captureDir, blobFiles[0]!));
      expect(storedBlob.includes(Buffer.from(RAW_CANARY))).toBe(false);
      expect(storedBlob.includes(Buffer.from(SECRET_CANARY))).toBe(false);
      const capList = await captureApp.request('/api/v1/capture', { headers: { Authorization: 'Bearer owner' } });
      const capListText = await capList.text();
      expect(capListText).not.toContain(RAW_CANARY);
      const capListJson = JSON.parse(capListText) as { captures: { id: string }[] };
      expect(capListJson.captures).toHaveLength(1);
      const retrieved = await captureApp.request(`/api/v1/capture/${capListJson.captures[0]!.id}`, {
        headers: { Authorization: 'Bearer owner' },
      });
      expect(retrieved.status).toBe(200);
      expect(await retrieved.text()).toBe(transcript);

      // 4. Case default: metadata-only bundle excludes raw capture/extra content.
      const caseApp = casesRoutes({ db, authenticate: auth, signingSeed: CASE_SEED });
      const createRes = await caseApp.request('/api/v1/cases', {
        method: 'POST',
        headers: { Authorization: 'Bearer analyst', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          caseId, title: 'Privacy fixture case', description: 'metadata only',
          sessionIds: [sessionId],
        }),
      });
      expect(createRes.status).toBe(201);
      const createText = await createRes.text();
      expect(createText).not.toContain(RAW_CANARY);
      expect(createText).not.toContain(SECRET_CANARY);
      const detailRes = await caseApp.request(`/api/v1/cases/${caseId}`, { headers: analystHeaders });
      expect(detailRes.status).toBe(200);
      const detailText = await detailRes.text();
      expect(detailText).not.toContain(RAW_CANARY);
      expect(detailText).not.toContain(SECRET_CANARY);

      const exportRes = await caseApp.request(`/api/v1/cases/${caseId}/export?format=json`, { headers: analystHeaders });
      expect(exportRes.status).toBe(200);
      const bundle = await exportRes.json() as {
        manifest: { evidenceMode: string; files: { path: string; kind: string }[] };
        files: Record<string, string>;
      };
      expect(bundle.manifest.evidenceMode).toBe('none');
      expect(bundle.manifest.files.some((f) => f.kind === 'evidence')).toBe(false);
      expect(JSON.stringify(bundle)).not.toContain(RAW_CANARY);
      for (const [name, b64] of Object.entries(bundle.files)) {
        const raw = Buffer.from(b64, 'base64');
        expect(raw.includes(Buffer.from(RAW_CANARY)), `case file ${name} leaked raw canary`).toBe(false);
        expect(raw.includes(Buffer.from(SECRET_CANARY)), `case file ${name} leaked secret canary`).toBe(false);
      }
      const tarRes = await caseApp.request(`/api/v1/cases/${caseId}/export?format=tar.gz`, { headers: analystHeaders });
      expect(tarRes.status).toBe(200);
      const tar = gunzipSync(Buffer.from(await tarRes.arrayBuffer()));
      expect(tar.includes(Buffer.from(RAW_CANARY))).toBe(false);
      expect(tar.includes(Buffer.from(SECRET_CANARY))).toBe(false);

      // 5. Read APIs and export registry surfaces.
      const browse = browseRoutes({ db, authenticate: auth });
      const indicatorApp = indicatorRoutes({ db, authenticate: auth });
      const findingsApp = findingsRoutes({ db, tokens: new Set(), authenticate: auth });
      for (const [label, response] of [
        ['sessions', await browse.request('/api/v1/sessions?machine=' + encodeURIComponent(machine), { headers: analystHeaders })],
        ['actions', await browse.request('/api/v1/actions?machine=' + encodeURIComponent(machine), { headers: analystHeaders })],
        ['indicators', await indicatorApp.request('/api/v1/indicators?machine=' + encodeURIComponent(machine), { headers: analystHeaders })],
        ['findings', await findingsApp.request('/api/v1/findings?machine=' + encodeURIComponent(machine), { headers: analystHeaders })],
      ] as const) {
        expect(response.status, `${label} status`).toBe(200);
        const text = await response.text();
        expect(text, `${label} API leaked canary`).not.toContain(RAW_CANARY);
        expect(text, `${label} API leaked secret`).not.toContain(SECRET_CANARY);
      }

      const expApp = exportRoutes({ db, authenticate: auth });
      const listRes = await expApp.request('/api/v1/export', { headers: analystHeaders });
      expect(listRes.status).toBe(200);
      const { datasets } = await listRes.json() as { datasets: { name: string }[] };
      expect(datasets.length).toBeGreaterThanOrEqual(13);
      for (const ds of datasets) {
        for (const format of ['json', 'csv'] as const) {
          const res = await expApp.request(`/api/v1/export/${ds.name}?format=${format}&limit=10000`, { headers: analystHeaders });
          expect(res.status, `${ds.name} ${format} status`).toBe(200);
          const text = await res.text();
          expect(text, `${ds.name} ${format} leaked canary`).not.toContain(RAW_CANARY);
          expect(text, `${ds.name} ${format} leaked secret`).not.toContain(SECRET_CANARY);
        }
      }
      const auditApp = auditRoutes({ db, authenticate: auth });
      const auditRes = await auditApp.request('/api/v1/audit/export', { headers: analystHeaders });
      expect(auditRes.status).toBe(200);
      const auditText = await auditRes.text();
      expect(auditText).not.toContain(RAW_CANARY);
      expect(auditText).not.toContain(SECRET_CANARY);

      // 6. Full public-schema DB scan catches any persisted copy.
      const tables = await db.execute(sql`
        SELECT table_name FROM information_schema.tables
        WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
        ORDER BY table_name
      `) as unknown as { table_name: string }[];
      expect(tables.length).toBeGreaterThan(20);
      for (const { table_name: tableName } of tables) {
        const quoted = tableName.replaceAll('"', '""');
        const rows = await db.execute(sql.raw(`SELECT row_to_json(t) AS row FROM "${quoted}" t`));
        const serialized = JSON.stringify(rows);
        expect(serialized, `raw canary leaked into DB table ${tableName}`).not.toContain(RAW_CANARY);
        expect(serialized, `secret canary leaked into DB table ${tableName}`).not.toContain(SECRET_CANARY);
      }

      const logText = logs.join('');
      expect(logText).not.toContain(RAW_CANARY);
      expect(logText).not.toContain(SECRET_CANARY);
    } finally {
      outSpy.mockRestore();
      errSpy.mockRestore();
      rmSync(captureDir, { recursive: true, force: true });
    }
  }, 60_000);
});
