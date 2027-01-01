#!/usr/bin/env node
/**
 * aperture-collector — standalone append-only audit-chain collector.
 * Commands: keygen, serve, doctor, verify. No Postgres/dashboard dependency.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { serve } from '@hono/node-server';
import { generateSignKey } from '../crypto/sign.js';
import { auditKeyFingerprint } from '../audit/core.js';
import { createLogger } from '../observability/logger.js';
import { collectorConfigFromResolvedEnv, collectorS3ConfigFromEnv } from './config.js';
import { loadSecretFiles } from '../config/secrets.js';
import { createCollectorStore } from './store-factory.js';
import { createCollectorApp } from './service.js';
import { runCollectorDoctor, formatCollectorDoctor, checkCollectorS3Preflight } from './doctor.js';
import { verifyCollectorStore } from './verify.js';
import { DirCollectorStore } from './dir-store.js';
import { S3CollectorStore } from './s3-store.js';

function usage(): void {
  process.stderr.write(`aperture-collector — append-only audit collector

Usage:
  aperture-collector keygen [--seed-file PATH] [--public-key-file PATH]
  aperture-collector serve
  aperture-collector doctor [--json] [--check-s3]
  aperture-collector verify (--dir PATH | --s3) [--server-public-key FILE]... [--sensor-public-key FILE]... [--collector-public-key FILE]... [--chain-id ID] [--json]
                                         (pin files may contain multiple raw/base64 keys for rotation windows)
`);
}

function b64(value: Uint8Array): string {
  return Buffer.from(value).toString('base64');
}

function readPublicKeysFile(path: string): Uint8Array[] {
  const raw = readFileSync(path);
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
      throw new Error('public key file must contain raw 1952-byte ML-DSA-65 keys or base64 key lines');
    }
    const decoded = Buffer.from(token, 'base64');
    if (decoded.length !== 1952 || decoded.toString('base64').replace(/=+$/, '') !== token.replace(/=+$/, '')) {
      throw new Error('public key file must contain raw 1952-byte ML-DSA-65 keys or base64 key lines');
    }
    keys.push(Uint8Array.from(decoded));
  }
  if (keys.length === 0) {
    throw new Error('public key file contains no ML-DSA-65 keys');
  }
  return keys;
}

function flagValue(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const value = args[i + 1];
  if (!value || value.startsWith('--')) throw new Error(`${name} requires a value`);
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

function positionalArgs(args: string[], valueFlags: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (valueFlags.includes(arg)) { i++; continue; }
    if (!arg.startsWith('-')) out.push(arg);
  }
  return out;
}

function keygen(args: string[]): void {
  const kp = generateSignKey(65);
  const seedFile = flagValue(args, '--seed-file');
  const pubFile = flagValue(args, '--public-key-file');
  console.log('# ML-DSA-65 collector receipt signing keypair (FIPS 204).');
  console.log('# PRIVATE SEED: store ONLY in an authorized vault. Never on endpoints, never in git.');
  if (seedFile) {
    writeFileSync(seedFile, `${b64(kp.privateSeed)}\n`, { mode: 0o600, flag: 'wx' });
    console.log(`# seed written to ${seedFile} (mode 0600)`);
  } else {
    console.log(`APERTURE_COLLECTOR_SIGNING_SEED=${b64(kp.privateSeed)}`);
  }
  if (pubFile) {
    writeFileSync(pubFile, `${b64(kp.publicKey)}\n`, { mode: 0o600, flag: 'wx' });
    console.log(`# base64 ML-DSA-65 public key written to ${pubFile} (mode 0600)`);
  } else {
    console.log(`APERTURE_COLLECTOR_PUBLIC_KEY=${b64(kp.publicKey)}`);
  }
  console.log(`# public-key fingerprint: ${auditKeyFingerprint(kp.publicKey)}`);
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === 'keygen') {
    keygen(rest);
    return;
  }
  if (cmd === 'doctor') {
    const report = runCollectorDoctor(process.env);
    if (rest.includes('--check-s3')) {
      const checks = await checkCollectorS3Preflight(process.env);
      report.checks.push(...checks);
      report.ok = report.checks.every((c) => c.status !== 'fail');
    }
    if (rest.includes('--json')) console.log(JSON.stringify(report, null, 2));
    else console.log(formatCollectorDoctor(report));
    if (!report.ok) process.exitCode = 1;
    return;
  }
  if (cmd === 'verify') {
    const dir = flagValue(rest, '--dir');
    const useS3 = rest.includes('--s3');
    if (!dir && !useS3) {
      process.stderr.write('aperture-collector verify: --dir PATH or --s3 is required\n');
      process.exit(2);
    }
    const serverKeyPaths = flagValues(rest, '--server-public-key');
    const sensorKeyPaths = flagValues(rest, '--sensor-public-key');
    const collectorKeyPaths = flagValues(rest, '--collector-public-key');
    const chainId = flagValue(rest, '--chain-id');
    const positional = positionalArgs(rest, ['--dir', '--server-public-key', '--sensor-public-key', '--collector-public-key', '--chain-id']);
    if (positional.length > 0) throw new Error(`unexpected argument: ${positional[0]}`);
    let store;
    if (useS3) {
      loadSecretFiles();
      store = new S3CollectorStore(collectorS3ConfigFromEnv(process.env));
    } else {
      store = new DirCollectorStore(dir!);
    }
    const serverPublicKeys = serverKeyPaths.flatMap(readPublicKeysFile);
    const sensorPublicKeys = sensorKeyPaths.flatMap(readPublicKeysFile);
    const collectorPublicKeys = collectorKeyPaths.flatMap(readPublicKeysFile);
    const result = await verifyCollectorStore({
      store,
      ...(serverPublicKeys.length > 0 ? { serverPublicKeys } : {}),
      ...(sensorPublicKeys.length > 0 ? { sensorPublicKeys } : {}),
      ...(collectorPublicKeys.length > 0 ? { collectorPublicKeys } : {}),
      ...(chainId ? { chainIds: [chainId] } : {}),
    });
    if (rest.includes('--json')) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      for (const chain of result.chains) {
        console.log(`${chain.ok ? 'ok' : 'FAIL'} ${chain.chainId}: entries=${chain.entries} checkpoints=${chain.checkpoints} receipts=${chain.receipts} head=${chain.headHash ?? 'none'}`);
        for (const warning of chain.warnings) console.log(`  warning: ${warning}`);
        for (const error of chain.errors) console.log(`  error: ${error}`);
      }
      for (const error of result.errors) console.log(`error: ${error}`);
      console.log(result.ok ? 'collector verification passed' : 'collector verification failed');
    }
    if (!result.ok) process.exit(1);
    return;
  }
  if (cmd === 'serve') {
    const log = createLogger(process.env['APERTURE_LOG_FORMAT'] === 'json' ? 'json' : 'text', 'aperture-collector');
    let config;
    let store;
    try {
      const loaded = loadSecretFiles();
      if (loaded.length > 0) log.info('secret_files.loaded', { count: loaded.length });
      config = collectorConfigFromResolvedEnv(process.env);
      store = await createCollectorStore(config.store);
    } catch (err) {
      log.error('collector.startup_failed', { error: err instanceof Error ? err.message : String(err) });
      process.exit(1);
    }
    const app = createCollectorApp({ config, store });
    const server = serve({ fetch: app.fetch, hostname: config.listenHost, port: config.listenPort }, (info) => {
      log.info('collector.listening', {
        host: config.listenHost,
        port: info.port,
        storageBackend: store.backend,
        collectorKeyFingerprint: config.collectorKeyFingerprint,
        serverKeyFingerprint: config.serverKeyFingerprint,
      });
    });
    let shuttingDown = false;
    const shutdown = (signal: string): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      log.info('collector.shutdown_started', { signal });
      const force = setTimeout(() => {
        log.error('collector.shutdown_timeout', { timeoutSeconds: 10 });
        process.exit(1);
      }, 10_000);
      force.unref();
      server.close(() => {
        log.info('collector.shutdown_complete', { signal });
        clearTimeout(force);
        process.exit(0);
      });
    };
    process.once('SIGTERM', () => shutdown('SIGTERM'));
    process.once('SIGINT', () => shutdown('SIGINT'));
    return;
  }
  usage();
  process.exit(2);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
