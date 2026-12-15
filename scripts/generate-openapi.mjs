#!/usr/bin/env node
/** Regenerate the committed OpenAPI snapshot from the server source.
 * Usage: node scripts/generate-openapi.mjs [--skip-build]
 */
import { execFileSync } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const skipBuild = process.argv.includes('--skip-build');
if (!skipBuild) {
  execFileSync('npm', ['--prefix', join(root, 'server'), 'run', 'build'], { stdio: 'inherit' });
}
const { openapiSpec } = await import(join(root, 'server', 'dist', 'api', 'openapi.js'));
const spec = openapiSpec();
if (spec?.openapi !== '3.1.0' || !spec.paths || Array.isArray(spec.paths)) {
  throw new Error('openapiSpec did not return an OpenAPI 3.1 paths object');
}
const out = join(root, 'contract', 'openapi.json');
await mkdir(dirname(out), { recursive: true });
await writeFile(out, `${JSON.stringify(spec, null, 2)}\n`);
console.log(`wrote ${out}`);
