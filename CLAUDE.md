# Aperture — notes for AI assistants

Read `docs/HOUSE-RULES.md` first. The plan is `docs/PLAN.md`.

## Layout

```
sensor/    Go module (go 1.27) — endpoint sensor
  crypto/    PQC seal/sign (stdlib crypto/mlkem + crypto/mldsa)
  paths/     Source path registry (macOS / Linux / Windows)
  redact/    Secret catalog + redaction — raw secrets NEVER ship
  sources/   Adapter contract + classification + PromptScanner;
             21 surfaces: claudecode/ codex/ cursor/ cursorcli/
             opencode/ geminicli/ copilotcli/ vscode/ roofamily/
             goose/ aider/ amp/ warp/ zed/ claudedesktop/ chatgptdesktop/
             finaladapters/ (qwen, kiro, openhands)
  vault/     Bitwarden/1Password migration — value: file → CLI stdin
             ONLY; Bitwarden MCP preferred when connected
  scan/      MCP / credential / inventory / hooks / skills scanners
  collector/ Schedule install + self-heal (launchd/systemd/schtasks)
  state/     SQLite cursors + outbox (advance only on server ack)
  push/      Sealed push client (fail-closed without ingest key)
  enforce/   Decision point (fail-closed; kill switch mid-flight)
  mcpproxy/  MCP stdio shim — gates tools/call before forwarding;
             RedactResults strips sensitive fields from responses
  decoy/     Plant server-minted canaries; watch reads/removals;
             only fingerprints persist locally, never values
  contract/  Go mirror of the server Zod schema + fixture validation
  cmd/       aperture-sensor CLI; gen-vectors (interop harness, test-only)
server/    TypeScript ESM (strict) — central server
  src/schema/  Zod event schema v1 — SINGLE SOURCE OF TRUTH for API shapes
  src/crypto/  PQC seal/sign (@noble/post-quantum, seed-based key forms)
  src/api/     Sealed ingest endpoint (batch-id dedup, fail-closed);
               collector checkin + machine health (ok/failing/late/silent)
  src/db/      Drizzle schema + append-only migrations (MANIFEST-guarded)
               + dedup-by-design persistor (upserts, merge semantics)
  src/findings/ Detection engine (fingerprinted idempotent findings),
               identity graph + Agent 360, lifecycle API (audit-logged)
  src/policy/  Observe-mode policy engine + projection reports
  src/auth/    Users/roles/hashed tokens, row-scoping, OIDC JIT, admin API;
               oidc.ts — full browser flow (state+nonce, back-channel
               code exchange, claim verification, JIT + token handoff)
  src/api/export.ts  Export registry — declared columns are the allowlist
  src/alerts/  Slack delivery, audit-log dedup (once per episode)
  src/governance/ Holds (TTL + decisions), decoys (fingerprint-only),
               access reviews (frozen snapshots, attestation)
  src/capture/ Sealed capture sink + API (ciphertext-only storage,
               owner/admin retrieval with vault seed, audit-logged)
  src/api/enforce.ts  Revocations + global halt; sensor policy bundle
  src/analytics/  Credential posture (age/exposure/recurrence, grades)
  src/dashboard/ Server-rendered single pane of glass (/, /findings, …)
  src/cli/     aperture-server CLI
contract/  Shared fixtures validated by BOTH pipelines
  events/      ingest batch fixtures (valid + must-reject)
  pqc-vectors.json  cross-language crypto vectors (committed, CI-checked)
scripts/   audit-crypto.mjs (PQC-only CI gate), interop.mjs
```

## Invariants — do not regress

- **Schema changes touch three places in one commit:** server Zod
  (`server/src/schema/events.ts`), Go mirror (`sensor/contract/types.go`),
  and the shared fixtures (`contract/events/`). Both test suites validate
  the same files; drift is a build failure.
- **PQC only.** No RSA/ECDH/ECDSA/X25519/Ed25519 in code.
  `node scripts/audit-crypto.mjs` is the CI gate. Classical (X25519-style)
  capture sealing is deliberately NOT used.
- **Canonical private-key form is the SEED** (64-byte ML-KEM d||z, 32-byte
  ML-DSA). Noble's expanded keys are derived on demand (`expandSeed`) —
  never stored or shipped; Go's `Bytes()` already returns seeds.
- **Seal wire format v1** ("APR1", suite 0x01) is byte-identical on both
  sides; header is AES-GCM AAD. Changing it means a new version byte +
  vectors + both implementations, never an in-place edit.
- **ML-DSA signing is deterministic** (Go `SignDeterministic`, noble
  `extraEntropy: false`) so cross-language vectors byte-match.
- **Redaction bounds are schema-enforced:** tool input ≤500 chars,
  credential evidence must contain the `…` mask marker (privacy canary),
  no prompt-text field exists anywhere in the schema. Adapters classify
  via `sources.Classify`, which redacts + caps input — never bypass it.
- **Cursors advance only on server ack** (`push.Flush` → acked ids).
  A failed push stays in the outbox and retries losslessly; never
  advance a watermark on a failed or dry-run push.
- **Push is fail-closed:** no `APERTURE_INGEST_PUBLIC_KEY` ⇒ no push;
  non-loopback URLs must be https. The server mirrors this: no ingest
  seed ⇒ 503, never plaintext acceptance.
- **Migrations are append-only.** `server/src/db/migrations/MANIFEST.txt`
  lists every shipped migration; `tests/migrations.test.ts` fails if a
  file is deleted/renumbered or the manifest drifts. Adding a migration:
  `npm run db:generate`, commit the SQL, add the manifest line.
- **Dedup-by-design persistor:** sessions merge (LEAST/GREATEST windows,
  largest counters), turns upsert by (session, external turn), actions
  `ON CONFLICT DO NOTHING`, batch ledger dedups replays. Token columns
  are bigint — never regress to int4.
- **Findings are fingerprinted leads, not proof.** `sha256(rule|anchor)`
  UNIQUE; re-scans recur (occurrence_count), never duplicate. Evidence
  bounded ≤1KB. Lifecycle transitions are human actions, guarded by
  current status, and audit-logged; rejected transitions log nothing.
- **DB tests share one disposable Postgres** — scope assertions AND
  cleanup to the fixture's own machine/ids; per-run batch ids (the
  ledger is global); clear fixture findings on setup (fingerprints are
  stable across runs). Never assert global counts or wipe whole tables.
- **Decoy planting never clobbers real files** (refuses existing paths),
  plants 0600, and retains only fingerprints in local state. A read
  (atime past plant) or removal is an observable event reported by
  fingerprint — the value never ships.
- **Policy sync never weakens silently.** An empty/failed bundle is
  refused (cached policy intact); the cache TTL then fails closed into
  holds. Revocations distribute on a ≤60s TTL and apply mid-flight.
- **Enforcement is opt-in and fail-closed.** Missing class, unknown
  rule, stale policy cache, malformed request ⇒ hold. The kill switch
  (agent revoke / global halt) blocks the NEXT call even in observe
  mode — it is an operator action, not a policy projection. Observe
  mode allows execution but records would_* in the reason.
- **Capture is ciphertext-only end to end.** The sensor seals on device;
  the ingest/capture APIs reject anything that isn't seal-v1 (magic
  check); the DB stores locators, never content; retrieval needs the
  vault seed, is owner/admin-scoped, and every retrieval is audit-logged.
  No key ⇒ 503, never a plaintext fallback.
- **Decoy values are shown once at mint; only salted fingerprints
  persist.** Holds/reviews dedup by (source, id) / (agent, period);
  decisions are single-shot (already-decided ⇒ 409) and audit-logged;
  expiry is a recorded decision, never silent.
- **Alerts are at-most-once per episode.** The audit row is written
  BEFORE delivery (a crash mid-send must not double-post); recovery
  (healthy checkin) resets the silence episode so the next silence
  re-alerts. Delivery failure is a warning, never a failed ingest.
- **Raw user tokens are shown once; only sha256 hashes persist.** Viewers
  are pinned to their own email via `scopedEmail` regardless of the
  request; sensor tokens are a separate machine credential class.
  Exports go through the registry (`src/api/export.ts`) — declared
  columns are the CSV header AND the JSON allowlist; never ad-hoc routes.
- **Policy decisions are keyed by event id** — re-evaluation is
  idempotent; observe mode records `would_hold`/`would_block`, never
  changes execution. Enforcement (hold/block) is Phase 4.
- **DB tests need a disposable Postgres** (`APERTURE_TEST_DB_URL`); they
  skip without it. Never point them at a real database. CI runs them
  against a service container.
- **Sanctioned third-party sensor deps:** modernc.org/sqlite (pure-Go
  SQLite) and github.com/klauspost/compress (zstd for Zed threads).
  Both keep static cross-compilation; new deps need justification.
  Adapters open source DBs
  with `mode=ro` — the sensor never writes to agent data.
- **Adapter correctness traps (tested, don't regress):** Claude Code
  turns key on `requestId` (streaming re-emissions must collapse, tool
  calls use max-not-sum); Codex `function_call`s buffer to the NEXT
  token_count turn and leftovers fold into the tail; Codex/Gemini input
  tokens INCLUDE cached — split before reporting; Gemini `message_update`
  backfills win; Cursor uses a keyed RANGE scan with SQL length filters
  (never a rowid walk over a multi-GB store).
- `contract/pqc-vectors.json` is generated by `node scripts/interop.mjs
  --write` (Go stdlib is the generator). CI fails if regeneration diffs.

## Workflows

```
cd sensor && go vet ./... && go test ./...
cd server && npm test && npm run typecheck && npm run lint
node scripts/interop.mjs          # cross-language PQC + contract gate
node scripts/audit-crypto.mjs     # PQC-only rule
```
