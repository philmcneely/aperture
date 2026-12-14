/**
 * Policy-bundle signing (ML-DSA-65) — canonical message construction.
 *
 * Mirrors sensor/enforce/canonical.go byte-for-byte: compact JSON,
 * fixed field order, sorted map keys, [] never null, timestamps as
 * RFC3339 UTC with SECOND precision. The sensor reconstructs these
 * bytes from the parsed bundle and verifies before applying; unsigned
 * or forged bundles are refused when a policy key is configured.
 *
 * The private seed comes from APERTURE_POLICY_SIGNING_SEED (vault/env
 * only). Without it, bundles ship unsigned — sensors running with the
 * embedded policy key will refuse them (fail-closed by design).
 */
import { sign } from '../crypto/sign.js';

export interface SignableGrant {
  agentId: string;
  toolClass: string;
  /** ISO timestamp; canonicalized to second precision UTC. */
  expiresAt: string;
}

/** Signed capability as carried in the bundle (claims + signature). */
export interface SignableCapability {
  agentId: string;
  sessionId: string;
  classes: string[];
  hosts: string[];
  issuedAt: string;
  expiresAt: string;
  signature: string;
}

export interface SignableBundle {
  mode: string;
  classDecisions: Record<string, string>;
  hostDecisions?: Record<string, string>;
  trifectaEscalation: boolean;
  revokedAgents: string[];
  globalHalt: boolean;
  grants: SignableGrant[];
  capabilities?: SignableCapability[];
  revokedCapabilities?: string[];
  ttlSeconds: number;
  issuedAt: string;
}

/** RFC3339 UTC, second precision — matches Go canonicalTime. */
export function canonicalTime(iso: string): string {
  return new Date(iso).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** JSON string escaping compatible with Go encoding/json for the
 * ASCII-dominated policy vocabulary (hosts, classes, ids). */
function jstr(s: string): string {
  return JSON.stringify(s);
}

function sortedMap(m: Record<string, string>): string {
  const keys = Object.keys(m).sort();
  return '{' + keys.map((k) => `${jstr(k)}:${jstr(m[k]!)}`).join(',') + '}';
}

/**
 * Canonical signed bytes for a bundle. Field order is FIXED (matches
 * bundleSignFields in canonical.go); do not reorder.
 */
export function canonicalBundleBytes(b: SignableBundle): Uint8Array {
  const grants = (b.grants ?? []).map(
    (g) => `{"agentId":${jstr(g.agentId)},"toolClass":${jstr(g.toolClass)},"expiresAt":${jstr(canonicalTime(g.expiresAt))}}`,
  );
  const caps = (b.capabilities ?? []).map(
    (c) =>
      `{"agentId":${jstr(c.agentId)},"sessionId":${jstr(c.sessionId)},` +
      `"classes":${JSON.stringify([...c.classes].sort())},"hosts":${JSON.stringify([...c.hosts].sort())},` +
      `"issuedAt":${jstr(canonicalTime(c.issuedAt))},"expiresAt":${jstr(canonicalTime(c.expiresAt))},` +
      `"signature":${jstr(c.signature)}}`,
  );
  const s =
    `{"mode":${jstr(b.mode)},` +
    `"classDecisions":${sortedMap(b.classDecisions ?? {})},` +
    `"hostDecisions":${sortedMap(b.hostDecisions ?? {})},` +
    `"trifectaEscalation":${b.trifectaEscalation ? 'true' : 'false'},` +
    `"revokedAgents":${JSON.stringify(b.revokedAgents ?? [])},` +
    `"globalHalt":${b.globalHalt ? 'true' : 'false'},` +
    `"grants":[${grants.join(',')}],` +
    `"capabilities":[${caps.join(',')}],` +
    `"revokedCapabilities":${JSON.stringify([...(b.revokedCapabilities ?? [])].sort())},` +
    `"ttlSeconds":${b.ttlSeconds},` +
    `"issuedAt":${jstr(b.issuedAt)}}`;
  return new TextEncoder().encode(s);
}

/** Sign a bundle; returns base64 ML-DSA-65 signature. */
export function signBundle(seed: Uint8Array, b: SignableBundle): string {
  return Buffer.from(sign(65, seed, canonicalBundleBytes(b))).toString('base64');
}
