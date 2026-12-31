/**
 * ML-DSA signatures (FIPS 204) — pure mode, deterministic, raw encodings.
 * Matches sensor/crypto/sign.go. ML-DSA-65 operational, ML-DSA-87 release root.
 * Fail-closed: verify returns false on ANY problem; callers must reject.
 */
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from 'node:crypto';

export type SignParams = 65 | 87;

function scheme(p: SignParams) {
  return p === 65 ? ml_dsa65 : ml_dsa87;
}

export interface SignKeyPair {
  publicKey: Uint8Array;
  /** 32-byte private seed — canonical FIPS 204 form, matches Go. Vault/HSM only. */
  privateSeed: Uint8Array;
}

export function generateSignKey(p: SignParams): SignKeyPair {
  const seed = Uint8Array.from(randomBytes(32));
  const { publicKey } = scheme(p).keygen(seed);
  return { publicKey, privateSeed: seed };
}

/** Derive the raw public key for a 32-byte ML-DSA seed. */
export function signPublicKey(p: SignParams, privateSeed: Uint8Array): Uint8Array {
  if (privateSeed.length !== 32) throw new Error('sign: private seed must be 32 bytes');
  return scheme(p).keygen(privateSeed).publicKey;
}

/** Expand a 32-byte seed to noble's internal expanded secret key. */
function expandSeed(p: SignParams, privateSeed: Uint8Array): Uint8Array {
  if (privateSeed.length !== 32) throw new Error('sign: private seed must be 32 bytes');
  return scheme(p).keygen(privateSeed).secretKey;
}

export function sign(p: SignParams, privateSeed: Uint8Array, message: Uint8Array): Uint8Array {
  // extraEntropy:false = pure deterministic ML-DSA (FIPS 204), matching
  // Go's SignDeterministic. Hedged (randomized) mode is the library default.
  return scheme(p).sign(message, expandSeed(p, privateSeed), { extraEntropy: false });
}

export function verify(
  p: SignParams,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    return scheme(p).verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
