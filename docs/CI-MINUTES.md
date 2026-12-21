# CI minute budget & self-hosted option

## Why the free-plan minutes ran out

GitHub bills runner minutes by OS multiplier on the free plan:
**Linux 1× · Windows 2× · macOS 10×**. The original CI ran the full
3-OS matrix on every PR; each macOS leg (~5–9 min wall) cost 50–90
billed minutes. Nine PRs plus reruns consumed ~90% of the 2,000-minute
allowance, almost entirely macOS.

## Current policy (implemented in ci.yml)

| Trigger | Matrix | Approx billed minutes |
|---|---|---|
| Pull request | Linux only (all jobs + container smoke) | ~20–25 |
| Push to main (merge) | Full 3-OS matrix | ~80–120 |
| Nightly 06:00 UTC | Full 3-OS matrix | ~80–120 |

- PRs still cross-compile **all six OS/arch targets** and enforce the
  binary size budget — only native macOS/Windows *test execution* moves
  to merge/nightly.
- `concurrency: cancel-in-progress` kills superseded runs on the same
  branch (force-pushes during review no longer double-bill).
- OS-specific test failures are caught at merge time, before release,
  and nightly catches drift between merges.
- The container smoke job builds the production image, boots the server,
  and verifies `/healthz`, non-root execution, `/app` HTML, and `/app/assets`
  loading — catches deployment-only regressions on every PR. It also runs a
  disposable Compose + Postgres live retest (`scripts/e2e-live.py`) covering a
  real hook decision, prompt-secret prevention + hook-status JSON, sealed
  ingest, offline timeline, signed case verify, and signed rule-bundle rollout.

Estimated steady state: ~10 PRs/month (~200) + ~20 merges (~2,000)…
if merge volume is high, drop the main-push matrix to Linux-only too
and rely on nightly for OS coverage (change the matrix expression to
`github.event_name == 'schedule'`). That caps usage at roughly
200 (PRs) + 30×100 (nightly) ≈ within budget only at low merge volume;
for heavy activity, self-host.

## Self-hosted option (ACTIVE for this repo)

Self-hosted runners are **free and unmetered** on any plan. This repo
uses the author's Apple Silicon Mac — the exact hardware the expensive
hosted macOS leg rents.

**Live setup (completed):**

- Runner: `aperture-mac-arm64`, labels `self-hosted,macOS,ARM64`,
  installed at `~/actions-runner-aperture`, running as a launchd service
  (`actions.runner.therandomsecurityguy-aperture.aperture-mac-arm64`).
- Workflow: `sensor-macos` job runs on `[self-hosted, macOS, ARM64]` for
  `push`/`schedule` events only — **never on `pull_request`**.
- Manage: `cd ~/actions-runner-aperture && ./svc.sh status|stop|start|uninstall`.

To add more self-hosted capacity (Linux/Windows), repeat with the
matching runner package and labels, then point the corresponding matrix
entries at them.

Setup steps for a new machine (one-time, ~5 minutes):

1. Repo → Settings → Actions → Runners → **New self-hosted runner**
   (macOS ARM64). Follow the download/configure instructions; install
   as a launchd service so it survives reboots:
   ```bash
   ./config.sh --url https://github.com/<owner>/aperture --token <TOKEN> --labels self-hosted,macos,arm64
   ./svc.sh install && ./svc.sh start
   ```
2. Change the macOS matrix entry from `macos-15-intel` to
   `[self-hosted, macos, arm64]`.
3. Optional: add a Linux box/VM with labels `self-hosted,linux` and a
   Windows machine similarly; the matrix can then be entirely
   self-hosted and the hosted-minute spend drops to ~0.

Security notes:
- The repo is **private**, so fork PRs can't reach the runner today.
  The workflow guard (`if: github.event_name != 'pull_request'`) keeps
  that true even if visibility ever flips: **never run self-hosted
  runners on PR code** — treat any PR-triggered self-hosted job as
  remote code execution on your hardware.
- The runner executes under the installing user; the sensor tests only
  write to temp dirs, but treat the runner as compromised-by-design.
- The runner service is independent of the sensor's dev launchd
  collector; stop it with `./svc.sh stop`.

## Quick levers if minutes get tight again

1. Matrix expression → schedule-only (nightly OS coverage).
2. Disable the nightly cron during quiet weeks.
3. `paths:` filters so docs-only PRs skip CI entirely.
4. Move the Postgres service container to the self-hosted Linux runner.
