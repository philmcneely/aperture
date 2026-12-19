import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { IngestBatchSchema } from '../src/schema/events.js';
import { DATASETS } from '../src/api/export.js';

const fixtureDir = join(import.meta.dirname, '../../contract/events');

function load(name: string): unknown {
  return JSON.parse(readFileSync(join(fixtureDir, name), 'utf8'));
}

describe('shared contract fixtures (Go sensor validates the same files)', () => {
  it('accepts the valid batch', () => {
    const result = IngestBatchSchema.safeParse(load('batch-valid-001.json'));
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.sessions).toHaveLength(1);
      expect(result.data.sessions[0]?.actions).toHaveLength(4);
    }
  });

  it('accepts schema v2 correlation, outcome, lineage, and provenance fields', () => {
    const result = IngestBatchSchema.safeParse(load('batch-valid-v2.json'));
    expect(result.success).toBe(true);
    if (result.success && result.data.schemaVersion === 2) {
      const session = result.data.sessions[0]!;
      expect(session.sessionTreeId).toBe('tree_fixture_0001');
      expect(session.actions[1]).toMatchObject({
        eventType: 'command.exec',
        toolCallId: 'call_v2_2',
        commandDialect: 'posix',
      });
      expect(session.actions[1]?.sourceRef?.recordIndex).toBe(1);
      expect(session.actions[2]).toMatchObject({
        eventType: 'command.result',
        exitCode: 0,
        durationMs: 5000,
      });
      expect(session.actions[4]).toMatchObject({
        eventType: 'permission.denied',
        decision: 'deny',
      });
    }
  });

  it('requires eventType on v2 actions and validates provenance fields', () => {
    const missing = load('batch-valid-v2.json') as {
      sessions: { actions: { eventType?: string }[] }[];
    };
    delete missing.sessions[0]?.actions[0]?.eventType;
    expect(IngestBatchSchema.safeParse(missing).success).toBe(false);

    const badDigest = load('batch-valid-v2.json') as {
      sessions: { actions: { sourceRef: { recordSha256?: string } }[] }[];
    };
    const sourceRef = badDigest.sessions[0]?.actions[0]?.sourceRef;
    if (!sourceRef) throw new Error('fixture shape changed');
    sourceRef.recordSha256 = 'not-a-digest';
    expect(IngestBatchSchema.safeParse(badDigest).success).toBe(false);
  });

  it('exposes v2 correlation/outcome/provenance fields through the export allowlist', () => {
    const columns = DATASETS['actions']?.columns.map((c) => c.name) ?? [];
    for (const name of ['eventType', 'toolCallId', 'subAgentId', 'sourceType', 'sourcePath', 'sourceRecordIndex', 'exitCode', 'durationMs', 'diffSha256', 'decision']) {
      expect(columns).toContain(name);
    }
    const sessionColumns = DATASETS['sessions']?.columns.map((c) => c.name) ?? [];
    expect(sessionColumns).toEqual(expect.arrayContaining(['parentSessionId', 'sessionTreeId', 'subAgentId']));
  });

  it('rejects an out-of-taxonomy action kind', () => {
    expect(IngestBatchSchema.safeParse(load('batch-invalid-kind.json')).success).toBe(false);
  });

  it('rejects unmasked credential evidence (privacy canary)', () => {
    expect(IngestBatchSchema.safeParse(load('batch-invalid-raw-secret.json')).success).toBe(false);
  });

  it('enforces the on-device redaction bound (input ≤500)', () => {
    const batch = load('batch-valid-001.json') as {
      sessions: { actions: { input?: string }[] }[];
    };
    const action = batch.sessions[0]?.actions[1];
    if (!action) throw new Error('fixture shape changed');
    action.input = 'x'.repeat(501);
    expect(IngestBatchSchema.safeParse(batch).success).toBe(false);
  });
});
