# Aperture — House rules

Adopted house rules for Aperture, plus security-specific rules.

## TypeScript (server/)

- **Strict TS only.** `noUncheckedIndexedAccess`, `verbatimModuleSyntax`,
  `noPropertyAccessFromIndexSignature`. No `any` in new code.
- **ESM-only.** `"type": "module"`. All relative imports use `.js` suffixes.
- **Single source of truth for API shapes.** `server/src/schema/` defines Zod
  schemas; HTTP routes, the MCP server, and the CLI all import them. The Go
  sensor mirrors them in `sensor/contract/` — **shared fixtures in
  `contract/events/` are validated by both pipelines**. Schema changes must
  update the fixtures and both sides in the same commit.
- **Migrations are append-only** (when the DB lands in Phase 1). A shipped
  migration is never deleted, renumbered, or edited.
- **Token/count columns are bigint.** Cache-token totals overflow int4.

## Go (sensor/)

- Standard library first. New third-party deps need justification in the PR.
- All parsed agent files are **untrusted input**: bounded reads, no panics on
  malformed data, fuzz tests for parsers. A parse failure is skipped with a
  warning, never fatal to a scan.
- The sensor is **read-only** on agent data in observe mode. It never writes
  into an agent's config or data directories.
- Errors degrade with warnings; a broken source must never look like a clean
  machine (report the failure in checkin telemetry).

## Cryptography — PQC only (both sides)

- **Approved:** ML-KEM-1024 (FIPS 203) for key establishment/sealing;
  ML-DSA-65/87 (FIPS 204) for signatures; AES-256-GCM for symmetric
  encryption; SHA-384/512 (SHA-256 only for non-secret dedup fingerprints);
  HKDF-SHA-384 for key derivation.
- **Forbidden:** RSA, finite-field DH, ECDH/ECDSA (incl. P-256),
  X25519/Ed25519, and hybrid modes that depend on a classical primitive.
  `scripts/audit-crypto.mjs` fails CI on these in Aperture-controlled code.
  Classical (X25519-style) capture sealing is deliberately NOT used.
- **No home-rolled crypto.** Go stdlib `crypto/mlkem` + `crypto/mldsa`;
  audited libraries on the TS side (pinned). Cross-language interop is
  proven by `contract/pqc-vectors.json` + `scripts/interop.mjs` in CI.
- **Fail closed:** no capture public key ⇒ no capture; unverifiable
  signature ⇒ reject; unreachable policy ⇒ hold (enforce mode, Phase 4).
- Private keys never live on endpoints or in git. Keygen output goes to an
  authorized vault; the server holds only public keys by default.

## Privacy invariants (CI-tested)

1. Raw secrets never ship or persist — redaction happens on device.
2. Prompt text never lands in the relational store. Features-only by
   default; full transcripts only via opt-in sealed capture.
3. Findings are leads for humans, never automated conclusions about people.
4. Non-loopback push URLs must be HTTPS, and every push payload is
   additionally sealed at the application layer (ML-KEM + AES-256-GCM).
5. Raw-content canaries are CI-tested across server DB, logs, APIs,
   exports, and default case bundles (`server/tests/privacy-canary.test.ts`);
   the logger redacts credential- and raw-content-shaped field names.

## Operational secrets

- Server secrets enter through mounted `<NAME>_FILE` inputs. Container
  definitions and `.env` files must never contain raw tokens, passwords,
  private seeds, webhook URLs, or provider credentials.
- Compose enforces `APERTURE_REQUIRE_SECRET_FILES=1`; the server refuses any
  supported raw environment value when that policy is enabled.
- Secret-file values are loaded once at startup, never logged, written back,
  or allowed to coexist with an ambiguous direct setting.
- Vault migration values still travel only through CLI stdin.

## Testing

- Both pipelines validate the same `contract/` fixtures — schema drift is a
  build failure, not a runtime surprise.
- Crypto changes require KAT/vector tests (`contract/pqc-vectors.json`).
- Dashboard page changes require `npm --prefix web test`: component tests
  with automated accessibility checks plus role-gated RBAC/viewer-scope
  assertions for the affected surfaces.
- Silent degradation is the failure mode to design against: anything that
  can be zero when it should not be gets an explicit canary.
