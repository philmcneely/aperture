# Aperture: Coverage & Enforcement Plan

Status: proposed · Date: 2026-12-13 · Builds on: v0.9.0 (feature-complete core)

Two questions, two workstreams:

1. **Coverage/visibility gaps** — what can still happen on a machine that
   Aperture never sees?
2. **Blocking** — detection tells you after the fact; what makes bad
   behavior *not happen*? Includes evaluation of ate.dev (Agent Substrate)
   and firma.ai (OpenFirma) as integration candidates.

---

## Part 0 — What enforcement already exists (baseline)

Aperture is **not** detection-only today. Shipped enforcement surfaces:

| Surface | Mechanism | Fail mode |
|---|---|---|
| Claude Code PreToolUse hook | `hooks install` → loopback decision endpoint (`enforce --port 8790`) | unreachable endpoint ⇒ ask (fail-closed) |
| MCP stdio shim | `mcp-proxy -- <cmd>` gates every `tools/call` before forwarding | fail-closed |
| Policy engine | allow/hold/block per tool class, observe mode, time-boxed hold grants | unclassified ⇒ hold; no rule ⇒ hold |
| Kill switches | global halt + per-agent revocation; stops the NEXT call | policy-cache expiry ⇒ hold, never silent allow |
| Policy sync | server-authoritative bundle, short TTL, revocations streamed | fetch failure ⇒ cache expires into holds |
| Prompt secrets | UserPromptSubmit hook blocks credential-shaped prompts | opt-in |
| Governance | access reviews (attest/revoke), decoy credentials with touch detection | human decisions, audit-logged |

**The honest gap:** all of it is *cooperative*. The agent must be wired
through the hook or proxy. A hostile or buggy agent process can ignore
`HTTP_PROXY`, spawn raw sockets, or call tools without the hook. There is
no containment boundary. That is exactly the gap OpenFirma and Substrate
each fill from opposite ends.

---

## Part 1 — Coverage & visibility gaps

Ranked by (real-world frequency × blindness), not by effort.

### 1.1 Web chat usage (biggest actual blind spot)
Most casual AI usage happens in a browser (ChatGPT/Claude/Gemini web),
which no adapter sees. Options, honest about tradeoffs:
- **Browser history metadata** (History SQLite per browser, read-only):
  domain + visit timestamps only — "this machine used chatgpt.com for
  3h yesterday." No content. Low effort, real signal, privacy-safe.
- **Managed-browser extension** (fleet opt-in): page-level prompt
  metadata via PromptScanner masking. Higher effort, fragile, needs
  explicit deployment consent. Defer until a fleet asks.
- **Do NOT** scrape browser local storage for conversation content —
  crosses the prompt-privacy line for marginal gain.

### 1.2 OS-assistant usage (unique coverage)
Siri / Apple Intelligence via `knowledgeC.db` (macOS, Full Disk Access).
Nothing else covers OS-level assistant usage and no billing connector
ever will. Read-only, TCC-gated, best-effort. ~3h + FDA friction.

### 1.3 Long-tail session adapters (on demand — unchanged policy)
Pi, Crush, Kimi Code, Grok Build, Hermes, Mantis. Trigger remains: a real
fleet machine shows the tool installed (inventory already detects
binaries). No speculative builds.

### 1.4 Network-destination metadata
Today `targetHost` exists only where the tool call exposes it. An agent
`curl`-ing an exfil endpoint inside a Bash tool call is invisible until
after the fact. Options:
- Parse shell tool-call inputs for network commands (cheap, partial —
  classifier extension, no new daemon).
- Egress-flow metadata via the enforcement layer (Part 2) — every
  proxied connection is a visibility event *and* a policy point.
- Do NOT build a packet sniffer; wrong tool for an endpoint sensor.

### 1.5 Supply-chain surface of the agents themselves
Inventory detects tools/skills/hooks; it does not fingerprint their
*dependencies*. A typosquatted MCP server or poisoned skill is the most
likely real compromise vector.
- MCP server provenance: record command + resolved binary path + hash
  in checkins (metadata only).
- Skill/hook content hashing: detect silent modification between scans
  (drift finding). Content never ships — hash only.
- Lockfile awareness for agent plugin dirs where they exist.

### 1.6 Trends & live updates (dashboard tier 2)
Daily action/spend/finding aggregates (1–2 small endpoints), sparklines
on overview, SSE or polling refresh. Previously scoped; still pending.

---

## Part 2 — Enforcement: making bad behavior not happen

### 2.0 Design constraints (non-negotiable, from house rules)
- **PQC-only** for anything Aperture signs/issues: ML-DSA-65/87,
  ML-KEM-1024, AES-256-GCM. CI audit enforces.
- **Fail-closed everywhere**; observe mode is explicit, never default
  for new blocking surfaces.
- **No raw secrets** in any policy, token, or audit record.
- **Source files never auto-modified**; agent config writes stay opt-in
  and announced (existing hooks-install precedent).
- Static Go binaries; no runtime deps on the endpoint.

### 2.1 Candidate evaluation

#### OpenFirma (firma-ai/openfirma) — L7 egress policy sidecar
What it is: local sidecar intercepts outbound HTTP(S), classifies into
canonical action classes (`code.read`, `communication.external.send`),
validates short-lived capability tokens (PASETO v4), evaluates **Cedar**
policies locally, injects credentials just-in-time on ALLOW, signs every
decision into a tamper-evident audit log. Authority sits off the hot
path; stale policy bundle ⇒ DENY. AARM-style decisions incl. STEP_UP
(human approval) and MODIFY (strip header). `firma run` wraps the agent
in a sandbox (bwrap/vz/wsl2/firecracker) so the proxy can't be bypassed.

Fit with Aperture: **conceptually near-identical to our enforce engine**
(classes, fail-closed, revocation, signed audit) but at the *network*
layer where we currently only see tool names. Complementary, not
overlapping.

Problems for direct integration:
1. **GPL-3.0.** Linking/embedding conflicts with BSD-3-Clause distribution.
   Process-level interop (run it side-by-side, exchange files/API calls)
   is fine; copying code or linking is not.
2. **PASETO v4 = Ed25519.** Classical asymmetric — violates our PQC-only
   rule for anything *Aperture* issues. We can consume their tokens as
   an external system, but cannot mint them.
3. Their own threat model admits: no coverage of MCP-over-stdio, local
   shell/file effects, raw sockets without `firma run` — i.e., exactly
   the surfaces our mcp-proxy and hooks already cover.

**Verdict: interoperate, don't embed.** Aperture as the *brain* (policy
authoring, identity, findings, audit aggregation), OpenFirma as an
optional *egress muscle* for teams that want Cedar/L7. Concretely:
- Export Aperture policy → Cedar bundle generator (server-side, one
  artifact per machine/agent; classDecisions → permit/forbid rules,
  revokedAgents → forbid principal, globalHalt → forbid all).
- Ingest OpenFirma signed decision logs → Aperture audit/decisions
  plane (verify their signatures with *their* key; re-attest into our
  ML-DSA chain on ingest).
- Findings on DENY bursts, unmapped-host attempts (exfil signal).
- Document the GPL boundary: separate process, no code sharing.

#### ate.dev Agent Substrate — containment runtime
What it is: Kubernetes-scale actor runtime. gVisor/Cloud Hypervisor
microVM per agent, SPIFFE X.509 identity (1h), **zero ambient
credentials** in sandboxes, default-deny networking, authenticated
ingress/egress gateways with destination policy + credential injection,
quarantine/blackholing of compromised actors, structured audit.

Fit with Aperture: this is the *containment* layer we deliberately don't
build. But it's a **platform, not an endpoint tool** — it runs agents
inside its own K8s substrate. Our sensors watch agents running on
developer machines (Claude Code on a laptop); those can't be retrofitted
into gVisor microVMs. Also SPIFFE X.509 = classical crypto (fine for
*their* plane; not something we adopt for Aperture-issued identity).

**Verdict: integration for server-side fleets, not laptops.**
- Where an org runs agents *on* Substrate: Aperture consumes its
  lifecycle/gateway/policy-violation telemetry (OTLP) as a source —
  actors become agents in our identity graph; egress denials become
  findings; quarantine events correlate with our kill switches.
- Aperture's registry/lineage answers Substrate's explicitly
  out-of-scope items: agent registry, hierarchy/lineage ("who made this
  sub-sub-agent"). Natural pairing: we're the observability plane they
  say the application layer must provide.
- Effort: one OTLP/HTTP ingest adapter + schema mapping. No crypto
  adoption, no runtime dependency.

### 2.2 First-party enforcement upgrades (the core work)

Ordered by value-per-risk. All PQC-only, all fail-closed.

**E1. Signed policy bundles (ML-DSA-65).**
Today the policy bundle travels over bearer-authenticated HTTP but is
unsigned. A compromised server or MITM with a stolen token can push
`mode: observe`. Sign bundles server-side (ML-DSA-65, key distinct from
release key), verify in `enforce/sync.go` before applying; bad signature
⇒ keep cache ⇒ expire into holds. Small, closes a real trust gap.

**E2. Hook coverage beyond Claude Code.**
Same InstallClaude pattern for the tools that support pre-execution
hooks: Codex (exec policy), Gemini CLI (tool hooks), OpenCode
(plugin/permission hooks). Each opt-in, announced, reversible
uninstall. Turns the decision endpoint from one-tool to fleet-wide.

**E3. Egress destination policy in mcp-proxy + shell classifier.**
Extend the engine's Request with destination metadata; policy gains
per-host allow/deny lists (default: observe). Shell tool-call inputs
parsed for network commands (`curl`, `wget`, `nc`, `ssh`) → classified
`network.egress` with host extracted. Blocks the classic
"agent curls attacker.com with your env" path *at the tool-call layer*
we already gate — no proxy or sandbox required. This is 80% of
OpenFirma's value for our deployment model, in ~300 lines, PQC-clean.

**E4. Capability-scoped sessions (Aperture-native, ML-DSA).**
Today policy is class-based per agent. Add optional per-session
capability grants: server mints a short-lived signed scope (agent,
session, allowed classes, host allowlist, expiry) — ML-DSA-65, our own
format (NOT PASETO). Decision endpoint checks scope before class rules.
This is the OpenFirma Stage-1 idea rebuilt PQC-native, and it composes
with the existing time-boxed hold grants.

**E5. STEP_UP flow (human approval for holds).**
Holds currently grant via API. Add the loop: hold → notification
(Slack webhook exists) → dashboard approve/deny button (governance page
exists) → grant issued → next call allowed. Nearly all parts exist;
this is wiring + a pending-holds view. Matches OpenFirma's STEP_UP and
AARM R4 without new infrastructure.

**E6. Tamper-evident decision audit.**
Decisions are audit-logged already; make the log *chain-signed*
(each record includes hash of predecessor, periodic ML-DSA checkpoint
signed by the server). Verifiable export via existing export registry.
Cheap, and it's the property OpenFirma sells hardest.

### 2.3 Containment for local agents (the honest boundary)
We will not build a sandbox runtime. What we *can* do without one:
- **`aperture-sensor run -- <agent cmd>`** (opt-in wrapper): sets proxy
  env, installs hooks for the session, enforces via E3 destination
  policy, and reports bypass attempts (raw-socket attempts visible via
  tool-call classification only — documented limitation).
- Document the bypass map openly, the way OpenFirma does: cooperative
  enforcement stops *mistakes and prompt injection*, not a fully
  hostile process. Hostile-process containment ⇒ run the agent on
  Substrate (2.1) or a VM; Aperture watches both.

---

## Part 3 — Sequencing

| PR | Scope | Depends on | Risk |
|---|---|---|---|
| A | E1 signed policy bundles + tests | — | low |
| B | E3 destination policy + shell network classifier | — | low |
| C | E5 STEP_UP wiring + pending-holds dashboard | — | low |
| D | E2 hook coverage (Codex/Gemini/OpenCode) | — | low, per-tool |
| E | E6 chain-signed decision audit | A (key infra reuse) | low |
| F | E4 capability-scoped sessions | A, E | medium |
| G | Coverage 1.1 browser-history metadata + 1.5 supply-chain hashing/drift | — | low |
| H | Coverage 1.2 Siri/knowledgeC (macOS, FDA) | — | medium (TCC) |
| I | OpenFirma interop: Cedar export + decision-log ingest | B (class vocabulary alignment) | medium (external, GPL boundary) |
| J | Substrate OTLP ingest adapter + lineage mapping | — | medium (external) |
| K | Dashboard trends + live updates (1.6) | — | low |

Recommended first slice: **A + B + C** — signed policy, destination
blocking, and the human-approval loop. That trio converts Aperture from
"cooperative detection with opt-in gates" into "verifiable, destination-
aware enforcement with a human circuit-breaker," entirely first-party
and PQC-clean. External integrations (I, J) follow once the vocabulary
is stable, and stay process-level.

## Explicit non-goals
- Embedding GPL code or adopting classical-crypto token formats for
  Aperture-issued artifacts.
- A sandbox/containment runtime (delegate to Substrate/VMs; document).
- Packet capture, browser content scraping, auto-modification of source
  files or unannounced agent-config writes.
- Speculative long-tail adapters (unchanged: real demand only).
