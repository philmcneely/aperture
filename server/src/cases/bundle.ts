/**
 * Signed portable case bundles — server-side collection + deterministic
 * manifest/index/signature export compatible with sensor `case verify`.
 * Bundles include metadata only (`evidenceMode: none`); raw capture paths are
 * never read or included.
 */
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { and, asc, eq, exists, inArray, or, sql } from 'drizzle-orm';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { Db } from '../db/client.js';
import { sessions, actionEvents } from '../db/schema.js';
import { findings, auditLog } from '../db/schema2.js';
import { indicators } from '../db/schema13.js';
import type { cases } from '../db/schema14.js';
import { sign, verify } from '../crypto/sign.js';

export type CaseRow = typeof cases.$inferSelect;

export interface CaseBundleData {
  sessions: Record<string, unknown>[];
  events: Record<string, unknown>[];
  findings: Record<string, unknown>[];
  indicators: Record<string, unknown>[];
  audit: Record<string, unknown>[];
}

export interface ManifestFileEntry {
  path: string;
  kind: string;
  sha512: string;
  bytes: number;
  records?: number;
}

export interface CaseManifest {
  schemaVersion: number;
  caseId: string;
  createdAt: string;
  tool: string;
  toolVersion: string;
  evidenceMode: 'none';
  files: ManifestFileEntry[];
}

export interface SignedCaseBundle {
  manifest: CaseManifest;
  manifestBytes: Buffer;
  signature: Buffer;
  publicKey: Buffer;
  files: Record<string, Buffer>;
}

export function sha512Hex(data: Uint8Array | string): string {
  return createHash('sha512').update(data).digest('hex');
}

function iso(v: Date | string | null | undefined): string | undefined {
  if (!v) return undefined;
  return v instanceof Date ? v.toISOString() : new Date(v).toISOString();
}

function compact<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

function ndjson(records: Record<string, unknown>[]): Buffer {
  if (records.length === 0) return Buffer.alloc(0);
  return Buffer.from(records.map((r) => JSON.stringify(r)).join('\n') + '\n', 'utf8');
}

export async function collectCaseSessions(db: Db, sessionIds: string[]) {
  if (sessionIds.length === 0) return [];
  return db.select().from(sessions)
    .where(inArray(sessions.id, sessionIds))
    .orderBy(asc(sessions.id))
    .limit(500);
}

export async function collectCaseFindings(db: Db, sessionRows: Awaited<ReturnType<typeof collectCaseSessions>>) {
  if (sessionRows.length === 0) return [];
  const evidenceSession = sql`coalesce(${findings.evidence}->>'sessionId',
    case when ${findings.rule} in ('trifecta_session', 'injection_sequence', 'destructive_call')
      then split_part(${findings.anchor}, '|', 1) end)`;
  return db.select().from(findings)
    .where(exists(db.select({ id: sessions.id }).from(sessions).where(and(
      inArray(sessions.id, sessionRows.map((s) => s.id)),
      eq(sessions.machineId, findings.machineId),
      eq(sessions.userEmail, findings.ownerEmail),
      sql`${sessions.id} = coalesce(${evidenceSession}, ${sessions.id})`,
    ))))
    .orderBy(asc(findings.id))
    .limit(500);
}

export async function collectCaseIndicators(
  db: Db,
  sessionRows: Awaited<ReturnType<typeof collectCaseSessions>>,
  sessionIds: string[],
) {
  if (sessionRows.length === 0 || sessionIds.length === 0) return [];
  const machineIds = [...new Set(sessionRows.map((s) => s.machineId))];
  const owners = [...new Set(sessionRows.map((s) => s.userEmail))];
  const idSet = new Set(sessionIds);
  const rows = await db.select().from(indicators)
    .where(and(inArray(indicators.machineId, machineIds), inArray(indicators.ownerEmail, owners)))
    .orderBy(asc(indicators.type), asc(indicators.value), asc(indicators.id))
    .limit(2000);
  return rows
    .filter((row) => row.samplePivots.some((p) => p.sessionId !== undefined && idSet.has(p.sessionId)))
    .slice(0, 500);
}

export async function collectCaseAudit(db: Db, caseId: string, findingIds: string[]) {
  const cond = findingIds.length > 0
    ? or(eq(auditLog.target, caseId), inArray(auditLog.target, findingIds))
    : eq(auditLog.target, caseId);
  return db.select().from(auditLog).where(cond).orderBy(asc(auditLog.seq)).limit(1000);
}

export async function collectCaseRecords(
  db: Db,
  caseId: string,
  sessionIds: string[],
): Promise<CaseBundleData> {
  const sessionRows = await collectCaseSessions(db, sessionIds);
  const sessionById = new Map(sessionRows.map((s) => [s.id, s]));
  const eventRows = sessionIds.length === 0 ? [] : await db.select().from(actionEvents)
    .where(inArray(actionEvents.sessionId, sessionIds))
    .orderBy(asc(actionEvents.sessionId), asc(actionEvents.ts), asc(actionEvents.seq), asc(actionEvents.id))
    .limit(10_000);
  const findingRows = await collectCaseFindings(db, sessionRows);
  const indicatorRows = await collectCaseIndicators(db, sessionRows, sessionIds);
  const auditRows = await collectCaseAudit(db, caseId, findingRows.map((f) => f.id));

  const sessionsOut = sessionRows.map((s) => compact({
    sessionId: s.id,
    externalSessionId: s.externalSessionId,
    toolSlug: s.toolSlug,
    agentId: s.agentId,
    userEmail: s.userEmail,
    machineId: s.machineId,
    hostname: s.hostname,
    startedAt: iso(s.startedAt),
    endedAt: iso(s.endedAt),
    repoRemote: s.repoRemote ?? undefined,
    gitBranch: s.gitBranch ?? undefined,
    parentSessionId: s.parentSessionId ?? undefined,
    sessionTreeId: s.sessionTreeId ?? undefined,
    subAgentId: s.subAgentId ?? undefined,
    tags: s.tags ?? undefined,
  }));

  const eventsOut = eventRows.map((a) => {
    const s = sessionById.get(a.sessionId);
    const sourceRef = (a.sourcePath || a.sourceRecordIndex !== null || a.sourceRecordSha256)
      ? compact({
        sourcePath: a.sourcePath ?? undefined,
        recordIndex: a.sourceRecordIndex ?? undefined,
        recordSha256: a.sourceRecordSha256 ?? undefined,
      })
      : undefined;
    return compact({
      eventId: a.id,
      sessionId: a.sessionId,
      turnId: a.turnId ?? undefined,
      seq: a.seq,
      ts: iso(a.ts),
      toolName: a.toolName,
      kind: a.kind,
      toolClass: a.toolClass,
      input: a.input ?? undefined,
      targetHost: a.targetHost ?? undefined,
      targetPath: a.targetPath ?? undefined,
      riskSignals: a.riskSignals ?? undefined,
      eventType: a.eventType ?? undefined,
      toolCallId: a.toolCallId ?? undefined,
      subAgentId: a.subAgentId ?? undefined,
      sourceType: a.sourceType ?? undefined,
      sourceRef,
      confidence: a.confidence ?? undefined,
      commandDialect: a.commandDialect ?? undefined,
      decision: a.decision ?? undefined,
      exitCode: a.exitCode ?? undefined,
      durationMs: a.durationMs ?? undefined,
      diffSha256: a.diffSha256 ?? undefined,
      diffBytes: a.diffBytes ?? undefined,
      toolSlug: s?.toolSlug ?? undefined,
      externalSessionId: s?.externalSessionId ?? undefined,
      userEmail: s?.userEmail ?? undefined,
      machineId: s?.machineId ?? undefined,
      hostname: s?.hostname ?? undefined,
    });
  });

  const findingsOut = findingRows.map((f) => compact({
    id: f.id, rule: f.rule, severity: f.severity, anchor: f.anchor,
    status: f.status, title: f.title, evidence: f.evidence,
    machineId: f.machineId ?? undefined, agentId: f.agentId ?? undefined,
    ownerEmail: f.ownerEmail ?? undefined, occurrenceCount: f.occurrenceCount,
    firstSeenAt: iso(f.firstSeenAt), lastSeenAt: iso(f.lastSeenAt),
  }));

  const indicatorsOut = indicatorRows.map((i) => compact({
    id: i.id, type: i.type, value: i.value, machineId: i.machineId, ownerEmail: i.ownerEmail,
    count: i.count, firstSeenAt: iso(i.firstSeenAt), lastSeenAt: iso(i.lastSeenAt),
    samplePivots: i.samplePivots,
  }));

  const auditOut = auditRows.map((a) => compact({
    seq: a.seq, id: a.id, ts: iso(a.ts), actor: a.actor, action: a.action,
    target: a.target, detail: a.detail ?? undefined,
    prevHash: a.prevHash ?? undefined, entryHash: a.entryHash ?? undefined,
  }));

  return { sessions: sessionsOut, events: eventsOut, findings: findingsOut, indicators: indicatorsOut, audit: auditOut };
}

export async function buildSignedCaseBundle(
  caseRow: CaseRow,
  data: CaseBundleData,
  signingSeed: Uint8Array,
  generatedAt: Date,
): Promise<SignedCaseBundle> {
  if (signingSeed.length !== 32) throw new Error('case signing seed must be 32 bytes');
  const publicKey = Buffer.from(ml_dsa65.keygen(signingSeed).publicKey);
  const generated = generatedAt.toISOString();
  const caseMeta = {
    schemaVersion: 1,
    caseId: caseRow.id,
    title: caseRow.title,
    description: caseRow.description,
    status: caseRow.status,
    ownerEmail: caseRow.ownerEmail,
    createdBy: caseRow.createdBy,
    createdAt: caseRow.createdAt.toISOString(),
    generatedAt: generated,
    evidenceMode: 'none',
    scope: caseRow.scope,
    counts: {
      sessions: data.sessions.length,
      events: data.events.length,
      findings: data.findings.length,
      indicators: data.indicators.length,
      audit: data.audit.length,
    },
  };
  const files: Record<string, Buffer> = {
    'case.json': Buffer.from(JSON.stringify(caseMeta, null, 2) + '\n', 'utf8'),
    'sessions.ndjson': ndjson(data.sessions),
    'events.ndjson': ndjson(data.events),
    'findings.ndjson': ndjson(data.findings),
    'indicators.ndjson': ndjson(data.indicators),
    'audit.ndjson': ndjson(data.audit),
    'signing.pub': publicKey,
  };
  const manifestEntries: ManifestFileEntry[] = [
    { path: 'case.json', kind: 'metadata', sha512: sha512Hex(files['case.json']!), bytes: files['case.json']!.length },
    ...(['sessions', 'events', 'findings', 'indicators', 'audit'] as const).map((kind) => {
      const path = `${kind}.ndjson`;
      const buf = files[path]!;
      return { path, kind, sha512: sha512Hex(buf), bytes: buf.length, records: data[kind].length };
    }),
    { path: 'signing.pub', kind: 'signing-public-key', sha512: sha512Hex(files['signing.pub']!), bytes: files['signing.pub']!.length },
  ];
  const manifest: CaseManifest = {
    schemaVersion: 1,
    caseId: caseRow.id,
    createdAt: caseRow.createdAt.toISOString(),
    tool: 'aperture-server',
    toolVersion: '1',
    evidenceMode: 'none',
    files: manifestEntries,
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  const signature = Buffer.from(sign(65, signingSeed, new Uint8Array(manifestBytes)));
  files['manifest.json'] = manifestBytes;
  files['manifest.json.sig'] = signature;
  return { manifest, manifestBytes, signature, publicKey, files };
}

function countJsonLines(data: Buffer): number {
  if (data.length === 0) return 0;
  const text = data.toString('utf8');
  if (!text.endsWith('\n')) throw new Error('record file is not newline terminated');
  const lines = text.slice(0, -1).split('\n');
  for (const line of lines) {
    if (line.length === 0) throw new Error('empty NDJSON line');
    JSON.parse(line);
  }
  return lines.length;
}

const ALLOWED_BUNDLE_FILES = new Set([
  'manifest.json', 'manifest.json.sig', 'signing.pub', 'case.json',
  'sessions.ndjson', 'events.ndjson', 'findings.ndjson', 'indicators.ndjson', 'audit.ndjson',
]);

export interface VerifiedBundle {
  manifest: CaseManifest;
  manifestBytes: Buffer;
  files: Record<string, Buffer>;
}

/** Verify an exported JSON bundle's structure, SHA-512 index, record counts,
 * metadata-only evidence mode, and ML-DSA-65 signature against publicKey. */
export function verifyPortableBundle(filesB64: Record<string, string>, publicKey: Uint8Array): VerifiedBundle {
  const files: Record<string, Buffer> = {};
  let total = 0;
  for (const [name, b64] of Object.entries(filesB64)) {
    if (!ALLOWED_BUNDLE_FILES.has(name)) throw new Error(`unexpected bundle file ${name}`);
    if (typeof b64 !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
      throw new Error(`invalid base64 for ${name}`);
    }
    const buf = Buffer.from(b64, 'base64');
    total += buf.length;
    if (buf.length > 16 * 1024 * 1024 || total > 32 * 1024 * 1024) throw new Error('bundle exceeds size bounds');
    files[name] = buf;
  }
  for (const required of ['manifest.json', 'manifest.json.sig', 'signing.pub', 'sessions.ndjson', 'events.ndjson', 'findings.ndjson']) {
    if (!files[required]) throw new Error(`missing required bundle file ${required}`);
  }
  const manifestBytes = files['manifest.json']!;
  let manifest: CaseManifest;
  try {
    manifest = JSON.parse(manifestBytes.toString('utf8')) as CaseManifest;
  } catch {
    throw new Error('manifest is not valid JSON');
  }
  if (manifest.schemaVersion !== 1 || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(manifest.caseId) ||
    (manifest.tool !== 'aperture-sensor' && manifest.tool !== 'aperture-server') ||
    !manifest.toolVersion || manifest.evidenceMode !== 'none' ||
    !Array.isArray(manifest.files) || manifest.files.length === 0 || manifest.files.length > 100 ||
    Number.isNaN(new Date(manifest.createdAt).getTime())) {
    throw new Error('manifest contract invalid');
  }
  if (!files['signing.pub']!.equals(Buffer.from(publicKey))) {
    throw new Error('bundle signing public key does not match configured trust key');
  }
  const sig = files['manifest.json.sig']!;
  if (!verify(65, publicKey, new Uint8Array(manifestBytes), new Uint8Array(sig))) {
    throw new Error('bundle signature invalid');
  }
  const listed = new Map<string, ManifestFileEntry>();
  for (const entry of manifest.files) {
    if (typeof entry.path !== 'string' || !ALLOWED_BUNDLE_FILES.has(entry.path) ||
      entry.path === 'manifest.json' || entry.path === 'manifest.json.sig' || listed.has(entry.path) ||
      !/^[0-9a-f]{128}$/.test(entry.sha512) || !Number.isInteger(entry.bytes) || entry.bytes < 0) {
      throw new Error('manifest entry invalid');
    }
    const buf = files[entry.path];
    if (!buf) throw new Error(`listed bundle file missing: ${entry.path}`);
    if (buf.length !== entry.bytes || sha512Hex(buf) !== entry.sha512) throw new Error(`digest mismatch for ${entry.path}`);
    if (['sessions', 'events', 'findings', 'indicators', 'audit'].includes(entry.kind)) {
      if (entry.path !== `${entry.kind}.ndjson`) throw new Error('record file kind/path mismatch');
      const lines = countJsonLines(buf);
      if (entry.records !== lines) throw new Error(`record count mismatch for ${entry.path}`);
    } else if (entry.kind === 'metadata') {
      if (entry.path !== 'case.json' || (entry.records ?? 0) !== 0) throw new Error('metadata entry invalid');
    } else if (entry.kind === 'signing-public-key') {
      if (entry.path !== 'signing.pub' || (entry.records ?? 0) !== 0) throw new Error('signing key entry invalid');
    } else if (entry.kind === 'evidence') {
      throw new Error('evidence files are not accepted by server import');
    } else {
      throw new Error('unknown manifest file kind');
    }
    listed.set(entry.path, entry);
  }
  for (const name of Object.keys(files)) {
    if (name === 'manifest.json' || name === 'manifest.json.sig') continue;
    if (!listed.has(name)) throw new Error(`unlisted bundle file ${name}`);
  }
  for (const kind of ['sessions', 'events', 'findings']) {
    if (!manifest.files.some((f) => f.kind === kind)) throw new Error(`manifest missing ${kind}`);
  }
  return { manifest, manifestBytes, files };
}

function tarHeader(name: string, size: number, mtime: number): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name.slice(0, 100), 0, 'utf8');
  header.write('0000644\0', 100, 'ascii');
  header.write('0000000\0', 108, 'ascii');
  header.write('0000000\0', 116, 'ascii');
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
  header.write(Math.max(0, Math.floor(mtime)).toString(8).padStart(11, '0') + '\0', 136, 'ascii');
  header.write('        ', 148, 'ascii'); // checksum placeholder
  header.write('0', 156, 'ascii');
  header.write('ustar\0', 257, 'ascii');
  header.write('00', 263, 'ascii');
  let sum = 0;
  for (const b of header) sum += b;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
  return header;
}

export function buildCaseTarGz(files: Record<string, Buffer>, mtime: Date): Buffer {
  const chunks: Buffer[] = [];
  for (const name of Object.keys(files).sort()) {
    const data = files[name]!;
    chunks.push(tarHeader(name, data.length, mtime.getTime() / 1000));
    chunks.push(data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad > 0) chunks.push(Buffer.alloc(pad, 0));
  }
  chunks.push(Buffer.alloc(1024, 0));
  return gzipSync(Buffer.concat(chunks));
}
