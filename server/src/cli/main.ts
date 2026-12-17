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

function usage(): void {
  process.stderr.write(`aperture-server — agentic security observability

Usage:
  aperture-server ingest keygen         generate the ML-KEM-1024 server ingest keypair
  aperture-server capture keygen        generate an ML-KEM-1024 capture keypair
  aperture-server demo seed             insert deterministic synthetic fleet data (APERTURE_DB_URL[_FILE])
  aperture-server demo token            mint a demo human-admin dashboard token (APERTURE_DB_URL[_FILE])
  aperture-server doctor                 check configuration, keys, DB, and dashboard assets
  aperture-server validate <batch.json> validate an ingest batch against schema v1
`);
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
