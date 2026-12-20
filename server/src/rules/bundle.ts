/**
 * Signed rule-catalog bundles (ML-DSA-65).
 *
 * Canonical signed bytes are compact JSON with recursively sorted object
 * keys, signed directly with pure ML-DSA-65 (deterministic). The Go sensor
 * mirrors this canonicalization byte-for-byte; `contract/rules/bundle-vector.json`
 * pins cross-language parity. Bundles always carry a monotonically increasing
 * generation so sensors can reject rollback/replay.
 */
import { createHash } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sign, verify } from '../crypto/sign.js';
import { RuleEngine } from './evaluate.js';
import { RuleSchema } from './schema.js';
import type { Rule } from './schema.js';

export const RULE_BUNDLE_FORMAT = 'aperture-rule-bundle-v1';
export const MAX_RULES_PER_BUNDLE = 500;

export interface RuleBundlePayload {
  format: typeof RULE_BUNDLE_FORMAT;
  generation: number;
  createdAt: string;
  rules: Rule[];
}

export interface SignedRuleBundle extends RuleBundlePayload {
  digest: string;
  signature: string;
}

export class RuleBundleError extends Error {}

/** Canonical JSON matching the Go sensor implementation: sorted keys,
 * compact separators, no HTML escaping, undefined properties omitted. */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((key) => obj[key] !== undefined).sort();
    return '{' + keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(obj[key])}`).join(',') + '}';
  }
  if (typeof value === 'number' && !Number.isFinite(value)) {
    throw new RuleBundleError('canonical JSON does not allow non-finite numbers');
  }
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return JSON.stringify(value);
  }
  throw new RuleBundleError(`canonical JSON unsupported value type ${typeof value}`);
}

export function canonicalRuleBundleBytes(payload: RuleBundlePayload): Uint8Array {
  return new TextEncoder().encode(canonicalJson({
    format: payload.format,
    generation: payload.generation,
    createdAt: payload.createdAt,
    rules: payload.rules,
  }));
}

export function sha512Hex(data: Uint8Array | string): string {
  return createHash('sha512').update(data).digest('hex');
}

export function canonicalBundleTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) throw new RuleBundleError('createdAt must be a valid timestamp');
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function validateGeneration(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > 2_147_483_647) {
    throw new RuleBundleError('generation must be a positive integer');
  }
  return value;
}

/** Validate and normalize raw canonical rule IR objects without sorting or
 * mutating their order. Duplicate IDs and invalid regex/schema fail closed. */
export function validateRuleBundleRules(input: unknown): Rule[] {
  if (!Array.isArray(input) || input.length < 1 || input.length > MAX_RULES_PER_BUNDLE) {
    throw new RuleBundleError(`rules must be an array of 1..${MAX_RULES_PER_BUNDLE} canonical rule objects`);
  }
  const parsed: Rule[] = [];
  const errors: string[] = [];
  input.forEach((raw, index) => {
    const result = RuleSchema.safeParse(raw);
    if (!result.success) {
      const issue = result.error.issues[0];
      errors.push(`rules[${index}]: ${issue?.path.join('.') || 'rule'} ${issue?.message ?? 'invalid'}`);
      return;
    }
    parsed.push(result.data);
  });
  if (errors.length > 0) throw new RuleBundleError(errors.slice(0, 8).join('; '));
  try {
    // Compiles every regex and rejects duplicate IDs.
    new RuleEngine(parsed);
  } catch (err) {
    throw new RuleBundleError(err instanceof Error ? err.message : String(err));
  }
  return parsed;
}

export function sortRulesById(rules: Rule[]): Rule[] {
  return [...rules].sort((a, b) => a.id.localeCompare(b.id));
}

export function buildSignedRuleBundle(
  signingSeed: Uint8Array,
  input: { generation?: unknown; createdAt?: unknown; rules: unknown },
): SignedRuleBundle {
  if (signingSeed.length !== 32) throw new RuleBundleError('rule signing seed must be 32 bytes');
  const generation = validateGeneration(input.generation);
  const createdAt = canonicalBundleTime(
    typeof input.createdAt === 'string' ? input.createdAt : new Date().toISOString(),
  );
  const rules = sortRulesById(validateRuleBundleRules(input.rules));
  const payload: RuleBundlePayload = { format: RULE_BUNDLE_FORMAT, generation, createdAt, rules };
  const bytes = canonicalRuleBundleBytes(payload);
  const digest = sha512Hex(bytes);
  const signature = Buffer.from(sign(65, signingSeed, bytes)).toString('base64');
  return { ...payload, digest, signature };
}

/** Verify an externally supplied signed bundle against the server's public
 * key, returning the parsed bundle in its signed order. */
export function verifySignedRuleBundle(input: unknown, publicKey: Uint8Array): SignedRuleBundle {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new RuleBundleError('signed rule bundle must be an object');
  }
  const raw = input as Record<string, unknown>;
  const allowed = new Set(['format', 'generation', 'createdAt', 'rules', 'digest', 'signature']);
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key)) throw new RuleBundleError(`signed rule bundle has unknown field ${key}`);
  }
  if (raw['format'] !== RULE_BUNDLE_FORMAT) throw new RuleBundleError('unsupported rule bundle format');
  const generation = validateGeneration(raw['generation']);
  if (typeof raw['createdAt'] !== 'string') throw new RuleBundleError('createdAt must be a string');
  const createdAt = canonicalBundleTime(raw['createdAt']);
  if (typeof raw['digest'] !== 'string' || !/^[0-9a-f]{128}$/.test(raw['digest'])) {
    throw new RuleBundleError('digest must be 128 lowercase hex characters (SHA-512)');
  }
  if (typeof raw['signature'] !== 'string' || raw['signature'].length === 0 || raw['signature'].length > 8192) {
    throw new RuleBundleError('signature must be a base64 ML-DSA-65 signature');
  }
  const rules = validateRuleBundleRules(raw['rules']);
  const payload: RuleBundlePayload = { format: RULE_BUNDLE_FORMAT, generation, createdAt, rules };
  const bytes = canonicalRuleBundleBytes(payload);
  const digest = sha512Hex(bytes);
  if (digest !== raw['digest']) throw new RuleBundleError('bundle digest does not match payload');
  let signature: Uint8Array;
  try {
    signature = Uint8Array.from(Buffer.from(raw['signature'], 'base64'));
  } catch {
    throw new RuleBundleError('signature is not valid base64');
  }
  if (!verify(65, publicKey, bytes, signature)) {
    throw new RuleBundleError('rule bundle signature invalid');
  }
  return { ...payload, digest, signature: raw['signature'] };
}

export function signingPublicKey(seed: Uint8Array): Uint8Array {
  if (seed.length !== 32) throw new RuleBundleError('rule signing seed must be 32 bytes');
  return ml_dsa65.keygen(seed).publicKey;
}

export interface RuleDiffEntry {
  id: string;
  before: { version: string; severity: string; enabled: boolean; enforce: boolean };
  after: { version: string; severity: string; enabled: boolean; enforce: boolean };
}

export function diffRuleSets(before: readonly Rule[], after: readonly Rule[]): {
  added: string[];
  removed: string[];
  changed: RuleDiffEntry[];
  unchanged: number;
} {
  const oldById = new Map(before.map((r) => [r.id, r]));
  const newById = new Map(after.map((r) => [r.id, r]));
  const added: string[] = [];
  const removed: string[] = [];
  const changed: RuleDiffEntry[] = [];
  let unchanged = 0;
  for (const id of [...newById.keys()].sort()) {
    const next = newById.get(id)!;
    const prev = oldById.get(id);
    if (!prev) {
      added.push(id);
      continue;
    }
    const same = prev.version === next.version && prev.severity === next.severity &&
      prev.enabled === next.enabled && prev.enforce === next.enforce &&
      canonicalJson(prev) === canonicalJson(next);
    if (same) {
      unchanged++;
    } else {
      changed.push({
        id,
        before: { version: prev.version, severity: prev.severity, enabled: prev.enabled, enforce: prev.enforce },
        after: { version: next.version, severity: next.severity, enabled: next.enabled, enforce: next.enforce },
      });
    }
  }
  for (const id of [...oldById.keys()].sort()) {
    if (!newById.has(id)) removed.push(id);
  }
  return { added, removed, changed, unchanged };
}
