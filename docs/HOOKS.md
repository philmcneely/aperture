# Live hooks

Aperture's opt-in live hooks ask the loopback enforcement endpoint for a
decision before an agent executes a tool call. Hooks are cooperative: the
host must honor the deny/ask response and a hostile process can bypass
in-process hooks.

## Local authentication

The enforcement daemon and generated hook scripts share a per-user token file:

- default: `~/.aperture/enforce.token`
- override: `APERTURE_ENFORCE_TOKEN_FILE` or `--token-file PATH`
- permissions: directory `0700`, file `0600`; symlinks and wider modes are
  rejected on Unix
- generated hooks contain only a safely encoded reference to the token-file
  path and read the credential at execution time; raw tokens are never
  embedded in agent configuration
- Python hooks bypass ambient/system HTTP proxies for loopback decisions so
  proxy settings cannot break enforcement or receive the bearer header
- `aperture-sensor enforce` and `hooks install` create the file if absent
- legacy `APERTURE_ENFORCE_TOKEN` is migrated atomically to that file; prefer
  supplying the local file through your secret/vault mechanism directly

If the token file is unavailable, requests fail authentication and hooks take
their documented fail-closed path.

## CLI

```bash
# Inspect declared hooks and scopes
aperture-sensor hooks status --tool all

# Preview without writing
aperture-sensor hooks install --tool cursor --dry-run

# User-scope install for the current OS user
aperture-sensor hooks install --tool copilot

# Managed/system policy target (requires appropriate OS privileges).
# Point --token-file at the target user's existing mode-0600 file; do not
# create a root-owned token when the agent runs as another user.
sudo aperture-sensor hooks install --tool cursor --scope managed \
  --token-file /Users/alice/.aperture/enforce.token

# Stage managed JSON at an explicit path; the configured token file encoded in
# the staged command must resolve to the final runtime path for the target user.
aperture-sensor hooks install --tool cursor --scope managed \
  --settings ./cursor-managed.json --token-file /Users/alice/.aperture/enforce.token

# Remove only Aperture entries
aperture-sensor hooks uninstall --tool cursor
```

`--tool all` selects every adapter supporting the requested scope. `--json`
emits structured changes/statuses. Existing malformed JSON is refused without
modification. The first install preserves the preexisting config as
`<path>.aperture.bak`, and replaced files are written atomically with mode
`0600`.

## Adapter matrix

| Tool (`--tool`) | Hook config / target | Events | Managed scope | Decision path |
|---|---|---|---|---|
| `claude` | `~/.claude/settings.json` | `PreToolUse`, `UserPromptSubmit` | yes | PreToolUse: Claude permission ask/deny; prompt-secret hook stays fail-open on outage by design |
| `codex` | `~/.codex/hooks.json` | `PreToolUse` | no | `onFailure: block`; deny JSON; holds render as deny with STEP_UP guidance |
| `gemini` | `~/.gemini/settings.json` | `BeforeTool` | yes | timeout in ms; top-level allow/deny decision; script exits 2 on reachable errors |
| `opencode` | `~/.config/opencode/plugin/aperture-decision.js` | `tool.execute.before` | no | plugin throws on non-allow/unreachable (v1+v2 API support) |
| `cursor` | `~/.cursor/hooks.json` | `preToolUse`, `beforeReadFile` | yes | native `permission: deny` JSON; endpoint failure emits deny and exits 2 |
| `copilot` | `~/.copilot/hooks/aperture.json` | `preToolUse` | yes | shared Copilot CLI / VS Code hook file; non-zero exit requests deny |
| `windsurf` | `~/.codeium/windsurf/hooks.json` | pre-read, pre-write, pre-command, pre-MCP | yes | exit 2 + stderr reason on deny/hold/unreachable |
| `qwen` | `~/.qwen/settings.json` | `PreToolUse` | yes | exit 2 + stderr reason on deny/hold/unreachable; strict JSON |

Managed paths by OS are declared in the adapter registry and are reported by
`hooks status --scope managed`. Codex and OpenCode intentionally do not invent
a managed path; use their documented user configuration or staging mechanism.

## Host trust and limits

- Codex requires interactive hook trust review (`/hooks`) after changes.
- Claude Code project/local hooks require workspace trust; managed delivery
  depends on the active policy tier.
- Cursor project hooks require workspace trust; managed policy requires the
  corresponding enterprise/team configuration.
- Gemini CLI hook crashes/timeouts are fail-open in the host; the generated
  script exits 2 on reachable errors, but host-level termination remains a
  documented limit.
- Qwen Code may fail-open on hook timeout/crash depending on host version;
  malformed config is never rewritten.
- Pre-action hooks are not a complete OS sandbox boundary.
