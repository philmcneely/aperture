/**
 * Signed rule bundle canonicalization + cross-language vector parity
 * (Go sensor <-> TS server), ML-DSA-65 verify, and tamper/rollback rejection.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  buildSignedRuleBundle,
  canonicalRuleBundleBytes,
  canonicalJson,
  verifySignedRuleBundle,
} from '../src/rules/bundle.js';
import type { Rule } from '../src/rules/schema.js';

const fixture = JSON.parse(
  readFileSync(join(import.meta.dirname, '../../contract/rules/bundle-vector.json'), 'utf8'),
) as {
  seedB64: string;
  bundle: { format: string; generation: number; createdAt: string; rules: Rule[]; digest: string; signature: string };
  canonicalB64: string;
  publicKeyB64: string;
};

const b64 = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'base64'));

describe('signed rule catalog bundle', () => {
  it('matches the Go sensor canonical bytes and signature byte-for-byte', () => {
    const canonical = canonicalRuleBundleBytes({
      format: fixture.bundle.format as 'aperture-rule-bundle-v1',
      generation: fixture.bundle.generation,
      createdAt: fixture.bundle.createdAt,
      rules: fixture.bundle.rules,
    });
    expect(Buffer.from(canonical).toString('base64')).toBe(fixture.canonicalB64);
    const verified = verifySignedRuleBundle(fixture.bundle, b64(fixture.publicKeyB64));
    expect(verified.generation).toBe(7);
    expect(verified.rules).toHaveLength(fixture.bundle.rules.length);
    // Deterministic signing with the same seed reproduces the Go signature.
    const rebuilt = buildSignedRuleBundle(b64(fixture.seedB64), {
      generation: fixture.bundle.generation,
      createdAt: fixture.bundle.createdAt,
      rules: fixture.bundle.rules,
    });
    expect(rebuilt.digest).toBe(fixture.bundle.digest);
    expect(rebuilt.signature).toBe(fixture.bundle.signature);
  });

  it('rejects tampering, wrong keys, unknown fields, and invalid rule sets', () => {
    const pub = b64(fixture.publicKeyB64);
    expect(() => verifySignedRuleBundle({ ...fixture.bundle, generation: 8 }, pub)).toThrow(/digest|signature/);
    const tamperedRules = structuredClone(fixture.bundle);
    tamperedRules.rules[0]!.title = 'Tampered title';
    expect(() => verifySignedRuleBundle(tamperedRules, pub)).toThrow(/digest|signature/);
    const otherSeed = b64(fixture.seedB64);
    otherSeed[0] = (otherSeed[0] ?? 0) ^ 0xff;
    const other = buildSignedRuleBundle(otherSeed, {
      generation: fixture.bundle.generation,
      createdAt: fixture.bundle.createdAt,
      rules: fixture.bundle.rules,
    });
    expect(() => verifySignedRuleBundle({ ...other }, pub)).toThrow(/signature/);
    expect(() => verifySignedRuleBundle({ ...fixture.bundle, extra: true }, pub)).toThrow(/unknown field/);
    expect(() => verifySignedRuleBundle({ ...fixture.bundle, format: 'other' }, pub)).toThrow(/format/);
    expect(() => verifySignedRuleBundle({ ...fixture.bundle, rules: [] }, pub)).toThrow(/rules/);
    // Duplicate IDs and invalid canonical IR fail validation.
    expect(() => buildSignedRuleBundle(b64(fixture.seedB64), {
      generation: 9, createdAt: '2026-12-20T10:00:00Z',
      rules: [fixture.bundle.rules[0], fixture.bundle.rules[0]],
    })).toThrow(/duplicate rule id/);
    const bad = structuredClone(fixture.bundle.rules[0]!) as unknown as Record<string, unknown>;
    bad['unknownField'] = true;
    expect(() => buildSignedRuleBundle(b64(fixture.seedB64), {
      generation: 9, createdAt: '2026-12-20T10:00:00Z', rules: [bad],
    })).toThrow();
    expect(canonicalJson({ b: 1, a: [true, null, 'x'] })).toBe('{"a":[true,null,"x"],"b":1}');
  });
});
