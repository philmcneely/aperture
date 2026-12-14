# Aperture

[![Aperture — see what your agents are doing](docs/images/aperture-lockup.svg)](docs/images/aperture-lockup.svg)

[![CI](https://github.com/therandomsecurityguy/aperture/actions/workflows/ci.yml/badge.svg)](https://github.com/therandomsecurityguy/aperture/actions/workflows/ci.yml)
[![BSD 3-Clause](https://img.shields.io/badge/License-BSD_3--Clause-blue.svg)](LICENSE)
[![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8.svg?logo=go&logoColor=white)](https://go.dev)
[![Node.js 22](https://img.shields.io/badge/Node.js-22-339933.svg)](https://nodejs.org)
[![PQC-only](https://img.shields.io/badge/crypto-PQC--only-b5432a.svg)](docs/HOUSE-RULES.md)

**See what your agents are doing.**

Aperture is agentic security observability: a lightweight cross-platform
sensor (macOS / Linux / Windows, ~10 MB static binary) and a central
server that answer the questions security teams actually ask about AI
agents on their fleet:

1. **What agents are running, where, and as whom?** — inventory + attribution
2. **What can each agent reach?** — tools, MCP servers, credentials, blast radius
3. **What did each agent actually do?** — action-grain audit trail
4. **Was any of it risky?** — lethal-trifecta scoring, exfiltration signals, findings
5. **Can we stop it?** — observe → enforce: holds, blocks, mid-flight kill switch

What makes it different:

- **Post-quantum only, end to end.** ML-KEM-1024 sealing, ML-DSA-65/87
  signatures, AES-256-GCM. No RSA/ECDH/X25519 anywhere in controlled code
  paths — a CI audit fails the build on classical asymmetric primitives.
  Releases carry an ML-DSA-87 root signature you can verify offline.
- **Observe before enforcing.** The policy engine first records the
  decisions it *would* make and publishes projection reports; enforcement
  (allow / hold / block / redact) is opt-in, class-by-class, fail-closed.
- **Privacy invariants, CI-tested.** Raw secrets never leave the device
  (on-device redaction); prompt text never lands in the database;
  transcripts are opt-in and sealed ciphertext-only; findings are leads
  for a human, never automated conclusions about people.
- **Dedup by design.** Deterministic ids everywhere; re-pushes merge,
  never double-count; findings recur on one row instead of flooding.
- **Decisions live in the system of record.** Holds, approvals, access
  reviews, revocations, and every retrieval are audit-logged — a chat
  thread is not evidence.

## Status

**v0.9.x** — feature-complete: all planned phases shipped (see
`docs/RELEASES.md` and the CHANGELOG). Releases are cut automatically
every 5 commits to main, with signed checksums and six prebuilt sensor
binaries.

| Component | What ships |
|---|---|
| `sensor/` (Go) | **21 source surfaces** (Claude Code, Codex, Cursor IDE + CLI, OpenCode, Gemini CLI, Copilot CLI, VS Code/Copilot Chat, Roo/Cline family, Goose, Aider, Warp, Zed, Continue, Amp, LM Studio, Qwen Code, Kiro, OpenHands, Claude Desktop/Cowork, ChatGPT Desktop); MCP/credential/hook/skill/inventory discovery; **prompt-secret detection + prevention hook**; on-device redaction; lossless sealed push; self-healing collector (launchd/systemd/Scheduled Task); sealed capture; opt-in enforcement (decision endpoint, kill switch, MCP proxy with result redaction); decoy planting/watch; **vault migration** (Bitwarden MCP preferred, bw/op CLI); release verification |
| `server/` (TypeScript) | Sealed ingest (dedup, fail-closed); Postgres persistence + append-only migrations; identity graph + Agent 360; findings engine; observe-mode policy + projections; enforcement control plane (revocations, grants); governance (holds, decoys, access reviews); credential-posture grades; RBAC + OIDC; export registry (10 datasets); Slack alerts; retention; React dashboard |
| `web/` (React) | Token-gated SPA at `/app`: overview, findings, agents, machines, posture, policy, holds |
| `client/` (TS) | `@aperture/client` — zero-dependency SDK; OpenAPI 3.1 at `/api/openapi.json`; read-only MCP tools at `/mcp` |
| `contract/` | Shared event fixtures + cross-language PQC vectors, tested by both pipelines |

## Quick start

Download a sensor binary from the [latest release](https://github.com/therandomsecurityguy/aperture/releases/latest), then:

```bash
# Verify the release (ML-DSA-87 root signature)
aperture-sensor verify-release SHA256SUMS.txt SHA256SUMS.txt.sig
shasum -a 256 -c SHA256SUMS.txt

# Scan this machine — read-only, nothing leaves the box
./aperture-sensor scan
./aperture-sensor push --dry-run     # preview what would ship
./aperture-sensor doctor             # sources, state, remote auth, collector
```

### Run the server

```bash
docker compose up -d postgres
cd sensor && go run ./cmd/aperture-sensor capture keygen   # vault the private seed!
cd ../server && npm install
APERTURE_DB_URL=postgres://aperture:aperture@127.0.0.1:5435/aperture \
APERTURE_INGEST_PRIVATE_SEED=<seed> APERTURE_TOKENS=<token> \
APERTURE_CAPTURE_PUBLIC_KEY=<public> npm run serve
```

Then point a sensor at it (`APERTURE_SERVER_URL`, `APERTURE_TOKEN`,
`APERTURE_INGEST_PUBLIC_KEY`) and `push`. Open `http://127.0.0.1:8788/app`
for the dashboard. Optional: `APERTURE_SLACK_WEBHOOK_URL` (alerts),
`APERTURE_OIDC_*` (federated sign-in), `APERTURE_CAPTURE_PRIVATE_SEED`
(vault-only, enables sealed-transcript retrieval),
`APERTURE_POLICY_SIGNING_SEED` (vault-only ML-DSA-65 seed — signs policy
bundles; sensors refuse unsigned bundles), `APERTURE_HOST_POLICY` (JSON
egress rules, e.g. `{"paste.rs":"block","*.corp.example.com":"allow"}`).

### Enforcement (opt-in)

```bash
./aperture-sensor enforce --port 8790        # loopback decision endpoint
./aperture-sensor hooks install --tool all   # wire Claude Code, Codex, Gemini CLI, OpenCode (opt-in; writes agent config; says so)
./aperture-sensor mcp-proxy -- <mcp-server>  # gate tools/call before forwarding
```

Per-tool: `--tool claude|codex|gemini|opencode`. Codex requires trust
review (`/hooks`) before its hook runs; Gemini's harness treats hook
crashes as warnings (our script exits 2 on any error so reachable
failures still block); the OpenCode plugin supports both v1 and v2
plugin APIs.

Policy bundles are ML-DSA-65 signed (server seed in vault; public key
committed at `contract/policy-signing.pub`, embedded in the binary) —
a stolen bearer token alone cannot weaken policy. Shell network
commands (`curl`/`nc`/`ssh`/…) are classified and gated against host
egress rules; live holds become STEP_UP approval requests (Slack +
dashboard → approve grants a time-boxed agent+class exception).
Cooperative enforcement stops mistakes and prompt injection — a fully
hostile process needs a sandbox/VM.

Server-side: `POST /api/v1/enforce/revoke` stops an agent's next call
mid-flight; approving a hold grants a time-boxed, scoped exception.

## Development

```bash
cd sensor && go test ./...                   # Go >= 1.27
cd server && npm install && npm test         # Node >= 22 (DB tier needs APERTURE_TEST_DB_URL)
cd web && npm install && npm run build
node scripts/interop.mjs                     # cross-language PQC contract
node scripts/audit-crypto.mjs                # PQC-only rule
```

House rules: strict TS, ESM-only, Zod schemas are the single source of
truth (Go mirrors them via shared fixtures), migrations append-only,
**PQC-only crypto** — see `docs/HOUSE-RULES.md`.

## Documentation

- [`docs/HOUSE-RULES.md`](docs/HOUSE-RULES.md) — engineering + crypto rules
- [`docs/RELEASES.md`](docs/RELEASES.md) — release cadence, signing, verification
- [`docs/CI-MINUTES.md`](docs/CI-MINUTES.md) — CI budget + self-hosted runners
- [`docs/WINDOWS-PATHS.md`](docs/WINDOWS-PATHS.md) — Windows path verification status
- **API contract**: `GET /api/openapi.json` (OpenAPI 3.1) · **MCP**: read-only `aperture_*` tools at `/mcp` · **SDK**: `client/` (`@aperture/client`)
- [`SECURITY.md`](SECURITY.md) — vulnerability reporting
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to contribute

## License

BSD 3-Clause — see [LICENSE](LICENSE).
