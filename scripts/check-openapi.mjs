#!/usr/bin/env node
/**
 * OpenAPI SDK drift gate:
 *   1. server/dist spec must match contract/openapi.json byte-for-byte
 *   2. every published operation must have an SDK method (or an explicit
 *      machine/binary/redirect exclusion)
 *   3. SDK must not call operations removed from the server contract
 *
 * Build the server first (or run scripts/generate-openapi.mjs).
 */
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const { openapiSpec } = await import(join(root, 'server', 'dist', 'api', 'openapi.js'));
const spec = openapiSpec();
const snapshotText = await readFile(join(root, 'contract', 'openapi.json'), 'utf8');
const snapshot = JSON.parse(snapshotText);
if (`${JSON.stringify(spec, null, 2)}\n` !== snapshotText) {
  throw new Error('OpenAPI snapshot is stale. Run: node scripts/generate-openapi.mjs');
}

// Deliberately machine/binary/redirect-only operations the JSON SDK does
// not wrap. New operations fail closed until classified here.
const excluded = new Set([
  'post|/api/v1/ingest/batch',       // sealed binary sensor upload
  'post|/api/v1/collector/checkin',  // sensor-scoped checkin (not a public SDK object surface)
  'post|/api/v1/otlp/v1/logs',       // high-volume machine telemetry
  'post|/api/v1/capture',            // sealed binary capture upload
  'get|/auth/oidc/login',            // browser redirect flow
  'get|/auth/oidc/callback',         // browser redirect flow
  'post|/auth/local-login',          // browser cookie login, not JSON SDK
]);

function specOperations(doc) {
  const out = new Set();
  for (const [path, item] of Object.entries(doc.paths)) {
    for (const method of Object.keys(item)) {
      if (['get', 'post', 'put', 'patch', 'delete'].includes(method)) out.add(`${method}|${path.replace(/\{[^}]+\}/g, '{}')}`);
    }
  }
  return out;
}

function normalizePath(raw) {
  return raw.split('?')[0].replace(/\$\{[^}]*\}/g, '{}');
}

function sdkOperations(source) {
  const out = new Map();
  // Raw/text/download helpers are GET variants. Template expressions are
  // normalized to OpenAPI-style {name}; query strings/path params ignored
  // for route identity.
  const re = /\bthis\.(get|getRaw|getText|download|post|postRaw|put|patch|delete)\s*\(\s*(?:query\s*\(\s*)?[`'"]([^`'"]+)[`'"]/g;
  for (const match of source.matchAll(re)) {
    const helper = match[1];
    const method = helper === 'post' || helper === 'postRaw' ? 'post'
      : helper === 'put' ? 'put'
      : helper === 'patch' ? 'patch'
      : helper === 'delete' ? 'delete'
      : 'get';
    out.set(`${method}|${normalizePath(match[2])}`, `${helper}(${match[2].slice(0, 80)})`);
  }
  return out;
}

const published = specOperations(spec);
const covered = sdkOperations(await readFile(join(root, 'client', 'src', 'index.ts'), 'utf8'));
const missing = [...published].filter((op) => !excluded.has(op) && !covered.has(op)).sort();
const stale = [...covered.keys()].filter((op) => !published.has(op) && op !== 'get|/api/openapi.json').sort();
if (missing.length || stale.length) {
  if (missing.length) console.error('Missing SDK coverage:\n' + missing.map((op) => `  ${op}`).join('\n'));
  if (stale.length) console.error('SDK calls operations absent from OpenAPI:\n' + stale.map((op) => `  ${op}`).join('\n'));
  throw new Error(`OpenAPI SDK drift (${missing.length} missing, ${stale.length} stale)`);
}
console.log(`OpenAPI snapshot current; SDK covers ${covered.size} operations (${excluded.size} explicit exclusions).`);
