/**
 * Pinned key-set helpers for key rotation windows. Verification selects the
 * signing key by the fingerprint carried in each envelope/checkpoint/receipt;
 * old public keys stay pinned until the retention horizon.
 */
import { auditKeyFingerprint } from './core.js';

export function dedupePublicKeysByFingerprint(keys: readonly Uint8Array[]): { keys: Uint8Array[]; fingerprints: string[] } {
  const seen = new Set<string>();
  const unique: Uint8Array[] = [];
  const fingerprints: string[] = [];
  for (const key of keys) {
    const fp = auditKeyFingerprint(key);
    if (seen.has(fp)) continue;
    seen.add(fp);
    unique.push(key);
    fingerprints.push(fp);
  }
  return { keys: unique, fingerprints };
}

/** Decode one or more 1952-byte ML-DSA-65 public keys from base64 text. */
export function decodePublicKeyList(
  raw: string | undefined,
  envName: string,
  expectedLength = 1952,
): Uint8Array[] {
  if (!raw || raw.trim() === '') return [];
  const tokens = raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s !== '');
  const out: Uint8Array[] = [];
  for (const token of tokens) {
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(token)) throw new Error(`${envName} must be base64`);
    const bytes = Buffer.from(token, 'base64');
    if (bytes.toString('base64').replace(/=+$/, '') !== token.replace(/=+$/, '')) {
      throw new Error(`${envName} must be base64`);
    }
    if (bytes.length !== expectedLength) {
      throw new Error(`${envName} must decode to ${expectedLength} bytes`);
    }
    out.push(Uint8Array.from(bytes));
  }
  return out;
}
