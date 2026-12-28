# Unix path mappings

Aperture's Go registry (`sensor/paths/registry.go`) is the single source of
truth for on-device data locations across macOS, Linux, and Windows. See
[`WINDOWS-PATHS.md`](WINDOWS-PATHS.md) for the Windows probe evidence.

## Verified on real Linux + macOS hosts (runner probe, Dec 2026)

The `unix-path-probe.yml` workflow installed npm-distributed agent CLIs on
`ubuntu-latest` and the self-hosted Apple Silicon macOS runner. Each job ran
the CLI `--version`/`--help` headlessly in a clean temporary `HOME` with XDG
overrides unset, snapshotted the resulting tree, built the sensor, and ran
`paths --json` + `paths --all --json` to diff discovered bundles against the
registry. Confirmed on both platforms:

| Source | Confirmed location | Evidence |
|---|---|---|
| Auggie | `~/.augment/sessions-v2` (+ `auth.json`) | bundle discovered after `auggie --version/--help`; session transcript files not created |
| CodeBuddy Code | `~/.codebuddy/projects` (+ logs/channels/local_storage) | bundle discovered after `codebuddy --version/--help`; session files not created |
| MiMo Code | `~/.local/share/mimocode/mimocode.db` (+ `-wal`/`-shm`) and `.config/mimocode`, `.cache/mimocode`, `.local/state/mimocode` | SQLite store bundle discovered after `mimo --version/--help`; session rows not created |
| Pi | `~/.pi/agent/sessions` (+ `auth.json`) | bundle discovered after `pi --version/--help`; session files not created |
| Reasonix | `~/.reasonix` state root | root observed after `reasonix --version/--help`; `sessions`/`projects` appear after a session |
| Paseo | `~/.paseo/paseo.db` (+ `-wal`/`-shm`) | bundle discovered after a brief `paseo daemon run` initialization; agent/session rows not created |
| Devin CLI | `~/.local/share/devin/cli` (`sessions.db` + WAL/SHM, `installation_id`, logs; Linux also `.config/devin/cli`) | bundle discovered after `devin list`; session rows not created. On macOS the CLI uses this XDG-style path, not `~/Library/Application Support/devin/cli` |
| Amp | Linux/macOS `~/.cache/amp/logs/cli.log` data root | created by `amp --version/--help`; registry expects `amp/threads` after a session |
| iFlow CLI | `~/.iflow` (`settings.json`, `log`) | created by `iflow --version/--help`; `projects` appears after a session |
| Letta Code | `~/.letta/settings.json` | created by `letta --version/--help`; `lc-local-backend/conversations` appears after a session |
| Qoder CLI | `~/.qoder` (auth/logs/tmp) | created by `qodercli --version/--help`; `projects` appears after a session |
| OpenCode | `~/.local/share/opencode`, `~/.config/opencode`, `~/.cache/opencode`, `~/.local/state/opencode` | XDG dirs created by `opencode --version` |
| Copilot CLI | `~/.copilot/logs` + Linux `~/.cache/copilot/pkg`, macOS `~/Library/Caches/copilot/pkg` | logs + versioned runtime cache observed |

Alongside Pi, Paseo, and Devin CLI above, the same Dec 2026 probe ran Qwen
Code, Kimi Code, Crush, OpenClaw, MiniMax Code, Factory Droid, and DeepSeek
Harness headlessly on Linux and macOS, but those CLIs did not create their
home data directories without a session; their paths remain unverified on all
three OS families. As with the Windows probe, session/history/config **rows**
inside the confirmed roots require an authenticated session, so OS
verification marks these locations `partial` (location observed; file-level
behavior unprobed) rather than `verified`.

The registry now reports `partial` on darwin/linux/windows for Auggie, iFlow
CLI, Letta Code, MiMo Code, Pi, Reasonix, Paseo, and Devin CLI based on the
Windows and Unix probe root/bundle observations.

## Running the Unix probe

`.github/workflows/unix-path-probe.yml` runs on manual dispatch and weekly
(Monday 09:00 UTC). It has two jobs:

1. **Linux** on hosted `ubuntu-latest` (best-effort npm installs, seed,
   snapshot, sensor discovery, registry diff, artifact upload).
2. **macOS** on the repo's self-hosted Apple Silicon runner, never on
   `pull_request`, with the same clean-HOME procedure.

Download artifacts with:

```bash
gh run download <run-id> -n unix-path-probe-linux
gh run download <run-id> -n unix-path-probe-macos
```

Each artifact contains `probe-report.json`, `probe-found.json`,
`probe-tree.json`, and `probe-doctor.txt`. Update the table above and the
capability registry `osVerification` fields from the report; gaps stay
warnings rather than failing the probe.
