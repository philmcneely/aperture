# Release cycle

**Cadence: one release every 5 commits on `main`** (first-parent count —
merged PRs and direct commits each count once).

## How it works

`.github/workflows/release.yml` runs on every push to `main`:

1. Counts first-parent commits.
2. When the count crosses a new multiple of 5 (and that count hasn't
   been released yet — guarded by a `release-count-N` marker tag), it:
   - builds all 6 sensor binaries (darwin/linux/windows × amd64/arm64),
   - generates `SHA256SUMS.txt`,
   - writes release notes from the commits since the previous tag,
   - tags `v0.<count/5>.0` and publishes a GitHub release with assets.
3. `workflow_dispatch` with `force: true` cuts a release on demand.

Versioning: `v0.MINOR.0` where MINOR = release number. Pre-1.0 while the
schema/API stabilizes; bump to v1 when the ingest contract freezes.

## Current state

main is at 16 first-parent commits. Releases due:

| Count | Version | Contents |
|---|---|---|
| 5 | v0.1.0 | Phase 0–1 foundations (backfilled tag) |
| 10 | v0.2.0 | Phase 2 security lens (backfilled tag) |
| 15 | v0.3.0 | Phase 3–4 governance + enforcement (backfilled tag) |
| 20 | v0.4.0 | next automatic release (React dashboard et al.) |

Backfilled tags mark historical boundaries; the first release with
built assets is cut at the next multiple of 5 (or forced manually).

## Sensor build flags and size budget

CI and release builds compile the sensor with `-trimpath -ldflags="-s -w"` plus
`-gcflags="github.com/aperture-security/aperture/sensor/sources/...=-l"`.
Disabling inlining only in the source-parser packages keeps the rule engine and
enforcement hot paths optimized while reducing every target by roughly 0.9 MB;
no feature or privacy behavior changes. CI enforces the 20 MiB hard cap and
reports per-target headroom (with a 256 KiB soft warning); the current minimum
headroom is >1.1 MiB on `windows/amd64`. The full Go test suite and the
rule-evaluation throughput guard still apply; if parser CPU becomes a concern,
target smaller parser subsets first rather than dropping the size guard.

## Security note

Releases are signed with **ML-DSA-87** (FIPS 204) when the
`APERTURE_RELEASE_SIGNING_SEED` CI secret is configured: the release
includes `SHA256SUMS.txt.sig` + `release-signing.pub`. Verify with:

```bash
aperture-sensor verify-release SHA256SUMS.txt SHA256SUMS.txt.sig
```

The public root key is committed at `contract/release-signing.pub` and
embedded in the sensor binary — verification never trusts the release
channel. Without the secret, releases ship checksums-only with a CI
warning. Apple notarization / Windows Authenticode remain
platform-imposed classical signatures (plan §6.3); the ML-DSA signature
is Aperture's own trust anchor alongside them.
