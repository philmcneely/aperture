#!/usr/bin/env node
/**
 * Read-only helper: fetch a collector chain export using a read-token file and
 * write it with mode 0600 for offline `aperture-server audit verify-export
 * --collector-export FILE`. Token values are never accepted as arguments or
 * printed; only the token file path/env pointer is used.
 *
 * Usage:
 *   APERTURE_COLLECTOR_READ_TOKEN_FILE=collector-read.token \
 *     node scripts/fetch-collector-export.mjs \
 *     https://collector.example <chainId> collector-export.json
 */
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';

const MAX_EXPORT_BYTES = 128 * 1024 * 1024;
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

function fail(message) {
  process.stderr.write(`fetch-collector-export: ${message}\n`);
  process.exit(1);
}

const [baseUrlArg, chainId, outPath] = process.argv.slice(2);
if (!baseUrlArg || !chainId || !outPath) {
  process.stderr.write(
    'usage: APERTURE_COLLECTOR_READ_TOKEN_FILE=FILE node scripts/fetch-collector-export.mjs <collector-url> <chain-id> <out.json>\n',
  );
  process.exit(2);
}

let base;
try {
  base = new URL(baseUrlArg);
} catch {
  fail('collector URL is invalid');
}
if (base.protocol !== 'https:' && base.protocol !== 'http:') {
  fail('collector URL must use http(s)');
}
if (base.protocol === 'http:' && !LOOPBACK.has(base.hostname) &&
    process.env.APERTURE_COLLECTOR_ALLOW_PLAINTEXT !== '1') {
  fail('non-loopback collector URL must use https (set APERTURE_COLLECTOR_ALLOW_PLAINTEXT=1 for controlled development)');
}
const tokenFile = process.env.APERTURE_COLLECTOR_READ_TOKEN_FILE;
if (!tokenFile) {
  fail('APERTURE_COLLECTOR_READ_TOKEN_FILE is required');
}
let token;
try {
  token = readFileSync(tokenFile, 'utf8').trim();
} catch {
  fail('read token file cannot be read');
}
if (!token) fail('read token file is empty');

const url = new URL(`/v1/chains/${encodeURIComponent(chainId)}/export`, base);
const res = await fetch(url, {
  method: 'GET',
  headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
  redirect: 'error',
});
if (!res.ok) {
  fail(`collector returned HTTP ${res.status}`);
}
const contentLength = Number(res.headers.get('content-length') ?? 'NaN');
if (Number.isFinite(contentLength) && contentLength > MAX_EXPORT_BYTES) {
  fail('collector export exceeds size bound');
}
const text = await res.text();
if (Buffer.byteLength(text, 'utf8') > MAX_EXPORT_BYTES) {
  fail('collector export exceeds size bound');
}
let parsed;
try {
  parsed = JSON.parse(text);
} catch {
  fail('collector export is not valid JSON');
}
if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
  fail('collector export must be a JSON object');
}
try {
  writeFileSync(outPath, text.endsWith('\n') ? text : `${text}\n`, { mode: 0o600 });
  chmodSync(outPath, 0o600);
} catch {
  fail('could not write output file');
}
process.stdout.write(`wrote collector export (${Array.isArray(parsed.entries) ? parsed.entries.length : 0} entries) to ${outPath}\n`);
