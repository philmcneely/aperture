/**
 * aperture-server CLI: key generation, demo seed, contract validation.
 */
import { readFileSync } from 'node:fs';
import { generateCaptureKey } from '../crypto/seal.js';
import { IngestBatchSchema } from '../schema/events.js';
import { openDb } from '../db/client.js';
import { seedDemoData } from './demo.js';
import { addUser, mintToken } from '../auth/auth.js';
import { runDoctor, formatDoctor } from '../doctor/doctor.js';
import { resolveSecretEnv } from '../config/secrets.js';
import { verifyExportBundle } from '../audit/verify.js';
import { checkpointChain, rotateChainKey } from '../audit/chain.js';
import { auditAnchorConfigFromEnv } from '../audit/anchor/config.js';
import { AuditAnchorWorker } from '../audit/anchor/worker.js';
import { auditAnchorStatus } from '../audit/anchor/status.js';
import type { AuditAnchorConfig } from '../audit/anchor/config.js';

function usage(): void {
  process.stderr.write(`aperture-server — agentic security observability

Usage:
  aperture-server ingest keygen         generate the ML-KEM-1024 server ingest keypair
  aperture-server capture keygen        generate an ML-KEM-1024 capture keypair
  aperture-server demo seed             insert deterministic synthetic fleet data (APERTURE_DB_URL[_FILE])
  aperture-server demo token            mint a demo human-admin dashboard token (APERTURE_DB_URL[_FILE])
  aperture-server doctor                 check configuration, keys, DB, and dashboard assets
  aperture-server audit verify-export <bundle.json> --server-public-key FILE
                                         [--server-public-key FILE]...
                                         [--collector-public-key FILE]...
                                         [--expected-chain-id ID]
                                         [--collector-export FILE]
                                         verify chain/checkpoints/anchor receipts offline and
                                         cross-check an independent collector export (key files
                                         may contain multiple raw/base64 keys for rotation)
  aperture-server audit checkpoint [--json]
                                         sign the current audit chain head (DB + audit seed)
  aperture-server audit rotate-key [--json]
                                         sign one rotation checkpoint with the new audit seed,
                                         linked to the latest old-key checkpoint
  aperture-server audit anchors [--json]  show external anchor cursor/delivery status
  aperture-server audit anchor run [--json]
                                         create checkpoint + run external anchoring now
  aperture-server validate <batch.json> validate an ingest batch against schema v1
`);
}

function readPublicKeys(path: string): Uint8Array[] {
  const raw = readFileSync(path);
  // Raw binary key files may contain one or more concatenated 1952-byte keys.
  if (raw.length >= 1952 && raw.length % 1952 === 0) {
    const keys: Uint8Array[] = [];
    for (let offset = 0; offset < raw.length; offset += 1952) {
      keys.push(Uint8Array.from(raw.subarray(offset, offset + 1952)));
    }
    return keys;
  }
  const text = raw.toString('utf8');
  const keys: Uint8Array[] = [];
  for (const rawToken of text.split(/[\s,]+/)) {
    const token = rawToken.trim();
    if (token === '' || token.startsWith('#')) continue;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(token)) {
      throw new Error('server public key must be a 1952-byte ML-DSA-65 key (raw or base64)');
    }
    const decoded = Buffer.from(token, 'base64');
    if (decoded.length !== 1952 ||
        decoded.toString('base64').replace(/=+$/, '') !== token.replace(/=+$/, '')) {
      throw new Error('server public key must be a 1952-byte ML-DSA-65 key (raw or base64)');
    }
    keys.push(Uint8Array.from(decoded));
  }
  if (keys.length === 0) throw new Error('public key file contains no ML-DSA-65 keys');
  return keys;
}

function flagValue(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const value = args[i + 1];
  if (!value) throw new Error(`${name} requires a value`);
  return value;
}

function flagValues(args: string[], name: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] !== name) continue;
    const value = args[i + 1];
    if (!value || value.startsWith('--')) throw new Error(`${name} requires a value`);
    out.push(value);
  }
  return out;
}

function b64(u8: Uint8Array): string {
  return Buffer.from(u8).toString('base64');
}

async function main(): Promise<void> {
  const [cmd, sub, ...rest] = process.argv.slice(2);
  if (cmd === 'ingest' && sub === 'keygen') {
    const kp = generateCaptureKey();
    console.log('# ML-KEM-1024 server ingest keypair (FIPS 203).');
    console.log('# PRIVATE SEED: store ONLY in an authorized vault. Never on endpoints, never in git.');
    console.log(`APERTURE_INGEST_PUBLIC_KEY=${b64(kp.publicKey)}`);
    console.log(`APERTURE_INGEST_PRIVATE_SEED=${b64(kp.privateSeed)}`);
    return;
  }
  if (cmd === 'capture' && sub === 'keygen') {
    const kp = generateCaptureKey();
    console.log('# ML-KEM-1024 capture keypair (FIPS 203).');
    console.log('# PRIVATE SEED: store ONLY in an authorized vault. Never on endpoints, never in git.');
    console.log(`APERTURE_CAPTURE_PUBLIC_KEY=${b64(kp.publicKey)}`);
    console.log(`APERTURE_CAPTURE_PRIVATE_SEED=${b64(kp.privateSeed)}`);
    return;
  }
  if (cmd === 'demo' && sub === 'seed') {
    const url = resolveSecretEnv()['APERTURE_DB_URL'];
    if (!url) {
      process.stderr.write('demo seed: APERTURE_DB_URL required\n');
      process.exit(1);
    }
    const { db, close } = await openDb(url);
    try {
      const result = await seedDemoData(db);
      console.log(`demo fleet seeded: ${result.machine} (${result.sessions} sessions, ${result.actions} actions, ${result.findings} new findings)`);
      console.log('Synthetic data only — re-running is idempotent.');
    } finally {
      await close();
    }
    return;
  }
  if (cmd === 'demo' && sub === 'token') {
    const url = resolveSecretEnv()['APERTURE_DB_URL'];
    if (!url) {
      process.stderr.write('demo token: APERTURE_DB_URL required\n');
      process.exit(1);
    }
    const { db, close } = await openDb(url);
    try {
      await addUser(db, 'demo@aperture.local', 'admin');
      const { token } = await mintToken(db, 'demo@aperture.local');
      console.log(`APERTURE_DEMO_TOKEN=${token}`);
    } finally {
      await close();
    }
    return;
  }
  if (cmd === 'doctor') {
    const report = await runDoctor();
    console.log(formatDoctor(report));
    if (!report.ok) process.exitCode = 1;
    return;
  }
  if (cmd === 'audit' && sub === 'rotate-key') {
    const jsonOut = rest.includes('--json');
    const env = resolveSecretEnv();
    const dbUrl = env['APERTURE_DB_URL'];
    if (!dbUrl) {
      process.stderr.write('audit rotate-key: APERTURE_DB_URL[_FILE] required\n');
      process.exit(1);
    }
    const rawSeed = env['APERTURE_AUDIT_SIGNING_SEED'] ?? env['APERTURE_POLICY_SIGNING_SEED'];
    const seedBytes = rawSeed ? Buffer.from(rawSeed.trim(), 'base64') : undefined;
    const signingSeed = seedBytes && seedBytes.length === 32 ? Uint8Array.from(seedBytes) : undefined;
    if (!signingSeed) {
      throw new Error('audit rotate-key: APERTURE_AUDIT_SIGNING_SEED (or policy fallback) must decode to 32 bytes');
    }
    const prevRaw = env['APERTURE_AUDIT_SIGNING_SEED_PREVIOUS']?.trim();
    let previousSigningSeed: Uint8Array | undefined;
    if (prevRaw) {
      const prevBytes = Buffer.from(prevRaw, 'base64');
      if (prevBytes.length !== 32) {
        throw new Error('audit rotate-key: APERTURE_AUDIT_SIGNING_SEED_PREVIOUS must decode to 32 bytes');
      }
      previousSigningSeed = Uint8Array.from(prevBytes);
    }
    const opened = await openDb(dbUrl);
    try {
      const result = await rotateChainKey(opened.db, signingSeed, {
        ...(previousSigningSeed ? { previousSigningSeed } : {}),
      });
      if (jsonOut) console.log(JSON.stringify(result, null, 2));
      else console.log(`rotated audit key ${result.rotatedFromKeyFingerprint} -> ${result.keyFingerprint}: checkpoint ${result.id} seq=${result.checkpointSeq} head=${result.headHash} rows=${result.rows}`);
      return;
    } finally {
      await opened.close();
    }
  }
  if (cmd === 'audit' && (sub === 'checkpoint' || sub === 'anchors' || (sub === 'anchor' && rest[0] === 'run'))) {
    const jsonOut = rest.includes('--json');
    const env = resolveSecretEnv();
    const dbUrl = env['APERTURE_DB_URL'];
    if (!dbUrl) {
      process.stderr.write('audit: APERTURE_DB_URL[_FILE] required\n');
      process.exit(1);
    }
    const rawSeed = env['APERTURE_AUDIT_SIGNING_SEED'] ?? env['APERTURE_POLICY_SIGNING_SEED'];
    const seedBytes = rawSeed ? Buffer.from(rawSeed.trim(), 'base64') : undefined;
    const signingSeed = seedBytes && seedBytes.length === 32 ? Uint8Array.from(seedBytes) : undefined;
    const opened = await openDb(dbUrl);
    try {
      if (sub === 'checkpoint') {
        if (!signingSeed) throw new Error('audit checkpoint: APERTURE_AUDIT_SIGNING_SEED (or policy fallback) must decode to 32 bytes');
        const result = await checkpointChain(opened.db, signingSeed);
        if (jsonOut) console.log(JSON.stringify(result ?? { checkpoint: null, note: 'no new head to checkpoint' }, null, 2));
        else if (result) console.log(`checkpoint ${result.id}: seq=${result.checkpointSeq} head=${result.headHash} rows=${result.rows}`);
        else console.log('no new head to checkpoint (empty log or already checkpointed)');
        return;
      }
      let anchorConfig: AuditAnchorConfig;
      try {
        anchorConfig = auditAnchorConfigFromEnv(env);
      } catch (err) {
        throw new Error(`audit anchor config: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (sub === 'anchors') {
        const status = await auditAnchorStatus(opened.db, anchorConfig.sinks.map((s) => s.sinkId));
        if (jsonOut) console.log(JSON.stringify(status, null, 2));
        else {
          if (status.sinks.length === 0) console.log('no anchor sinks configured or recorded');
          for (const sink of status.sinks) {
            console.log(`${sink.sinkId}${sink.configured ? '' : ' (recorded)'}: seq=${sink.lastCollectedSeq} checkpoint=${sink.lastAnchorCheckpointId ?? 'none'} failures=${sink.consecutiveFailures}${sink.lastError ? ` error=${sink.lastError}` : ''}`);
          }
        }
        return;
      }
      if (rest.slice(1).some((a) => !a.startsWith('-'))) throw new Error(`unexpected argument: ${rest.slice(1).find((a) => !a.startsWith('-'))}`);
      if (!anchorConfig.enabled) throw new Error('audit anchoring not configured (APERTURE_AUDIT_ANCHOR_SINKS unset)');
      if (!signingSeed) throw new Error('audit anchor run: APERTURE_AUDIT_SIGNING_SEED (or policy fallback) must decode to 32 bytes');
      const worker = new AuditAnchorWorker({ db: opened.db, signingSeed, config: anchorConfig });
      const summary = await worker.runOnce({ checkpoint: true, force: true, waitForLock: true });
      if (jsonOut) console.log(JSON.stringify(summary, null, 2));
      else {
        console.log(`checkpoint: ${summary.checkpoint?.created ? summary.checkpoint.id : 'none created'}`);
        for (const sink of summary.sinks) {
          console.log(`${sink.sinkId}: entries=${sink.entriesDelivered} batches=${sink.batches} checkpoints=${sink.checkpointsDelivered}${sink.errors.length ? ` errors=${sink.errors.join('; ')}` : ''}`);
        }
        for (const err of summary.errors) console.log(`error: ${err}`);
      }
      if (summary.errors.length > 0 || summary.sinks.some((s) => s.errors.length > 0)) process.exitCode = 1;
      return;
    } finally {
      await opened.close();
    }
  }
  if (cmd === 'audit' && sub === 'verify-export') {
    const pubPaths = flagValues(rest, '--server-public-key');
    const collectorPubPaths = flagValues(rest, '--collector-public-key');
    const expectedChainId = flagValue(rest, '--expected-chain-id');
    const collectorExportPath = flagValue(rest, '--collector-export');
    const positional: string[] = [];
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === '--no-require-checkpoint') continue;
      if (arg === '--server-public-key' || arg === '--collector-public-key' ||
          arg === '--expected-chain-id' || arg === '--collector-export') {
        i++; continue;
      }
      if (!arg.startsWith('-')) positional.push(arg);
    }
    const bundlePath = positional[0];
    if (!bundlePath || pubPaths.length === 0) {
      process.stderr.write('audit verify-export: bundle path and --server-public-key FILE are required\n');
      process.exit(2);
    }
    const publicKeys = pubPaths.flatMap(readPublicKeys);
    const collectorPublicKeys = collectorPubPaths.flatMap(readPublicKeys);
    const raw: unknown = JSON.parse(readFileSync(bundlePath, 'utf8'));
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      process.stderr.write('audit verify-export: export must be a JSON object\n');
      process.exit(1);
    }
    let collectorExport: Record<string, unknown> | undefined;
    if (collectorExportPath) {
      const collectorRaw: unknown = JSON.parse(readFileSync(collectorExportPath, 'utf8'));
      if (typeof collectorRaw !== 'object' || collectorRaw === null || Array.isArray(collectorRaw)) {
        process.stderr.write('audit verify-export: collector export must be a JSON object\n');
        process.exit(1);
      }
      collectorExport = collectorRaw as Record<string, unknown>;
    }
    const result = verifyExportBundle(raw as Record<string, unknown>, {
      publicKeys,
      ...(collectorPublicKeys.length > 0 ? { collectorPublicKeys } : {}),
      expectedChainId,
      requireCheckpoint: !rest.includes('--no-require-checkpoint'),
      ...(collectorExport ? { collectorExport } : {}),
    });
    console.log(JSON.stringify(result, null, 2));
    if (!result.ok) process.exit(1);
    return;
  }
  if (cmd === 'validate' && sub) {
    const raw: unknown = JSON.parse(readFileSync(sub, 'utf8'));
    const result = IngestBatchSchema.safeParse(raw);
    if (!result.success) {
      console.error(`invalid: ${sub}`);
      for (const issue of result.error.issues) {
        console.error(`  ${issue.path.join('.')}: ${issue.message}`);
      }
      process.exit(1);
    }
    console.log(`ok: ${sub} (${result.data.sessions.length} sessions, schema v${result.data.schemaVersion})`);
    void rest;
    return;
  }
  usage();
  process.exit(2);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
