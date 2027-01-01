/**
 * Generated coverage registry parity + coverage-matrix API and checkin
 * telemetry persistence. Fixture-scoped machine ids; cleanup before+after.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { coverageRoutes } from '../src/api/coverage.js';
import { CheckinSchema } from '../src/api/collector.js';
import { machineCoverage } from '../src/db/schema15.js';
import { machines } from '../src/db/schema.js';
import { persistCheckin } from '../src/db/persist.js';
import {
  COVERAGE_NOTES,
  COVERAGE_REGISTRY,
  COVERAGE_SCHEMA_VERSION,
  COVERAGE_SUMMARY,
  COVERAGE_VERIFICATION_EVIDENCE,
} from '../src/coverage-registry.generated.js';
import type { Checkin } from '../src/api/collector.js';

const contract = JSON.parse(
  readFileSync(join(import.meta.dirname, '../../contract/coverage.json'), 'utf8'),
) as {
  schemaVersion: number;
  summary: Record<string, number>;
  notes: string[];
  surfaces: unknown[];
  verificationEvidence: unknown;
};

describe('generated coverage registry', () => {
  it('matches the committed shared contract byte-for-byte', () => {
    expect(COVERAGE_SCHEMA_VERSION).toBe(contract.schemaVersion);
    expect(COVERAGE_SUMMARY).toEqual(contract.summary);
    expect(COVERAGE_NOTES).toEqual(contract.notes);
    expect(COVERAGE_REGISTRY).toEqual(contract.surfaces);
    expect(COVERAGE_VERIFICATION_EVIDENCE).toEqual(contract.verificationEvidence);
    expect(COVERAGE_VERIFICATION_EVIDENCE.entries).toHaveLength(168);
    expect(COVERAGE_REGISTRY.length).toBeGreaterThanOrEqual(21);
    // Every surface explicitly carries labels and truthful status fields.
    for (const surface of COVERAGE_REGISTRY) {
      expect(surface.labels.length).toBeGreaterThan(0);
      expect(['verified', 'unverified']).toContain(surface.verification);
      expect(['trust-gated', 'none']).toContain(surface.enforcement);
      expect(surface.osVerification['windows']).toMatch(/verified|partial|unverified/);
    }
  });

  it('checkin schema accepts bounded coverage telemetry and rejects invalid shapes', () => {
    const valid = CheckinSchema.safeParse({
      machineId: 'm_cov', hostname: 'host', userEmail: 'u@example.com',
      intervalMinutes: 30, pushedAt: '2026-12-20T10:00:00Z',
      batchesAcked: 0, sessionsShipped: 0, durationMs: 5,
      sourcesPresent: [], coverageVersion: 1,
      coverage: [{
        agent: 'claude-code', detected: true, sessions: 1, events: 2,
        lastObservedAt: '2026-12-20T09:00:00Z', hookInstalled: true,
        diagnostics: [{ kind: 'malformed-jsonl-line', count: 1 }],
      }],
    });
    expect(valid.success).toBe(true);
    const bad = CheckinSchema.safeParse({
      machineId: 'm_cov', hostname: 'host', userEmail: 'u@example.com',
      intervalMinutes: 30, pushedAt: '2026-12-20T10:00:00Z',
      batchesAcked: 0, sessionsShipped: 0, durationMs: 5,
      sourcesPresent: [],
      coverage: [{ agent: 'claude-code', detected: true, sessions: -1, events: 0, hookInstalled: false }],
    });
    expect(bad.success).toBe(false);
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('coverage matrix API + checkin telemetry', () => {
  let db: Db;
  let close: () => Promise<void>;
  const pid = process.pid;
  const machine = `m_covmatrix_${pid}`;
  const host = `cov-host-${pid}`;

  const authenticate = async (h: string) => {
    if (h === 'Bearer analyst') return { userId: 'a', email: 'a@example.com', role: 'analyst' as const };
    if (h === 'Bearer viewer') return { userId: 'v', email: 'v@example.com', role: 'viewer' as const };
    return null;
  };

  const checkin = (coverage: NonNullable<Checkin['coverage']>): Checkin => ({
    machineId: machine, hostname: host, userEmail: 'owner@example.com',
    intervalMinutes: 30, pushedAt: '2026-12-20T10:00:00Z',
    batchesAcked: 1, sessionsShipped: 2, durationMs: 50,
    sourcesPresent: ['claude-code'], coverageVersion: 1, coverage,
  });

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(machineCoverage).where(eq(machineCoverage.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
  }, 30_000);

  afterAll(async () => {
    await db.delete(machineCoverage).where(eq(machineCoverage.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
    await close?.();
  });

  it('persists per-integration telemetry, replaces stale rows, and serves the registry matrix', async () => {
    await persistCheckin(db, checkin([
      {
        agent: 'claude-code', detected: true, sessions: 2, events: 5,
        lastObservedAt: '2026-12-20T09:59:00Z', hookInstalled: true,
        diagnostics: [{ kind: 'malformed-jsonl-line', count: 2, message: 'malformed JSONL lines skipped' }],
      },
      {
        agent: 'codex', detected: false, sessions: 0, events: 0, hookInstalled: false,
      },
    ]));
    const app = coverageRoutes({ db, authenticate });
    expect((await app.request('/api/v1/coverage/matrix', { headers: { Authorization: 'Bearer viewer' } })).status).toBe(403);
    expect((await app.request('/api/v1/coverage/matrix')).status).toBe(403);
    const res = await app.request('/api/v1/coverage/matrix', { headers: { Authorization: 'Bearer analyst' } });
    expect(res.status).toBe(200);
    const body = await res.json() as {
      registrySchemaVersion: number;
      notes: string[];
      summary: Record<string, number>;
      surfaces: unknown[];
      fleet: {
        machinesReportingCoverage: number;
        agents: Record<string, {
          detectedMachines: number; hookInstalledMachines: number; sessions: number; events: number;
          lastObservedAt: string | null;
          diagnostics: { machineId: string; hostname: string; kind: string; count: number; message?: string }[];
        }>;
      };
      machines: {
        machineId: string; hostname: string; lastCheckin: string | null; health: string;
        coverage: { agent: string; detected: boolean; sessions: number; events: number; lastObservedAt: string | null; hookInstalled: boolean; diagnostics: { kind: string; count: number }[] }[];
      }[];
    };
    expect(body.registrySchemaVersion).toBe(contract.schemaVersion);
    expect(body.notes).toEqual(contract.notes);
    expect(body.summary).toEqual(contract.summary);
    expect(body.surfaces).toEqual(contract.surfaces);
    expect(body.fleet.machinesReportingCoverage).toBeGreaterThanOrEqual(1);
    const fleet = body.fleet.agents['claude-code']!;
    expect(fleet.detectedMachines).toBeGreaterThanOrEqual(1);
    expect(fleet.hookInstalledMachines).toBeGreaterThanOrEqual(1);
    expect(fleet.sessions).toBeGreaterThanOrEqual(2);
    expect(fleet.events).toBeGreaterThanOrEqual(5);
    expect(fleet.lastObservedAt).toBe('2026-12-20T09:59:00.000Z');
    const diag = fleet.diagnostics.find((d) => d.machineId === machine && d.kind === 'malformed-jsonl-line');
    expect(diag).toMatchObject({ hostname: host, count: 2, message: 'malformed JSONL lines skipped' });

    const mine = body.machines.find((m) => m.machineId === machine)!;
    expect(mine.hostname).toBe(host);
    expect(['ok', 'failing', 'late', 'silent']).toContain(mine.health);
    const cov = mine.coverage.find((c) => c.agent === 'claude-code')!;
    expect(cov).toMatchObject({ detected: true, sessions: 2, events: 5, hookInstalled: true });
    expect(cov.lastObservedAt).toBe('2026-12-20T09:59:00.000Z');
    expect(cov.diagnostics[0]).toMatchObject({ kind: 'malformed-jsonl-line', count: 2 });

    // Re-reporting a smaller integration list removes rows no longer reported.
    await persistCheckin(db, checkin([
      { agent: 'codex', detected: true, sessions: 1, events: 1, lastObservedAt: '2026-12-20T10:00:00Z', hookInstalled: false },
    ]));
    const rows = await db.select().from(machineCoverage).where(eq(machineCoverage.machineId, machine));
    expect(rows).toHaveLength(1);
    expect(rows[0]?.agent).toBe('codex');
    expect(rows[0]?.detected).toBe(true);

    // Coverage omitted by an older sensor preserves existing rows.
    await persistCheckin(db, {
      machineId: machine, hostname: host, userEmail: 'owner@example.com',
      intervalMinutes: 30, pushedAt: '2026-12-20T10:05:00Z',
      batchesAcked: 0, sessionsShipped: 0, durationMs: 1, sourcesPresent: [],
    });
    const preserved = await db.select().from(machineCoverage).where(eq(machineCoverage.machineId, machine));
    expect(preserved).toHaveLength(1);
  }, 30_000);
});
