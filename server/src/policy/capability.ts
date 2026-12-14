/**
 * Session capabilities (plan E4) — the OpenFirma Stage-1 idea rebuilt
 * PQC-native: a short-lived, ML-DSA-65-signed scope that bounds what ONE
 * session of ONE agent may attempt. Class rules still apply on top; a
 * capability can only NARROW authority, never widen it.
 *
 * Wire format (canonical JSON, fixed field order — mirrors
 * sensor/enforce/capability.go; cross-language fixture pins equality):
 *   {"agentId":…,"sessionId":…,"classes":[…sorted],"hosts":[…sorted],
 *    "issuedAt":…,"expiresAt":…}
 * Signature: base64 ML-DSA-65 over those bytes, same operational key
 * family as policy bundles (seed vault/env only). NOT PASETO — no
 * classical crypto anywhere in Aperture-issued artifacts.
 *
 * Enforcement semantics (sensor side):
 *   - a request carrying a sessionId with NO valid capability for it
 *     holds (fail-closed) when capability mode is active
 *   - class not in cap.classes → block (scope violation, not a hold:
 *     approval cannot widen a signed scope)
 *   - egress host not matching cap.hosts → block
 *   - expired/revoked/bad-signature capability → hold
 */
import { sign, verify } from '../crypto/sign.js';
import { canonicalTime } from '../policy/signing.js';

export interface CapabilityClaims {
  agentId: string;
  sessionId: string;
  /** Allowed tool classes (sorted). Empty = no classes allowed. */
  classes: string[];
  /** Allowed egress host patterns (sorted; exact or *.suffix). Empty =
   * no egress allowed. */
  hosts: string[];
  issuedAt: string;
  expiresAt: string;
}

function jstr(s: string): string {
  return JSON.stringify(s);
}

/** Canonical signed bytes — fixed field order, sorted arrays. */
export function canonicalCapabilityBytes(c: CapabilityClaims): Uint8Array {
  const classes = [...c.classes].sort();
  const hosts = [...c.hosts].sort();
  const s =
    `{"agentId":${jstr(c.agentId)},` +
    `"sessionId":${jstr(c.sessionId)},` +
    `"classes":${JSON.stringify(classes)},` +
    `"hosts":${JSON.stringify(hosts)},` +
    `"issuedAt":${jstr(canonicalTime(c.issuedAt))},` +
    `"expiresAt":${jstr(canonicalTime(c.expiresAt))}}`;
  return new TextEncoder().encode(s);
}

export interface SignedCapability {
  claims: CapabilityClaims;
  /** base64 ML-DSA-65 over canonicalCapabilityBytes. */
  signature: string;
}

export function signCapability(seed: Uint8Array, claims: CapabilityClaims): SignedCapability {
  const normalized: CapabilityClaims = {
    ...claims,
    classes: [...claims.classes].sort(),
    hosts: [...claims.hosts].sort(),
    issuedAt: canonicalTime(claims.issuedAt),
    expiresAt: canonicalTime(claims.expiresAt),
  };
  return {
    claims: normalized,
    signature: Buffer.from(sign(65, seed, canonicalCapabilityBytes(normalized))).toString('base64'),
  };
}

export function verifyCapability(publicKey: Uint8Array, cap: SignedCapability): boolean {
  try {
    return verify(65, publicKey, canonicalCapabilityBytes(cap.claims), Uint8Array.from(Buffer.from(cap.signature, 'base64')));
  } catch {
    return false;
  }
}
