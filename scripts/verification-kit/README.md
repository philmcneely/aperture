# Manual GUI/IDE verification kit

This kit covers surfaces that cannot be driven headlessly (GUI desktop apps,
IDE extensions, or CLIs blocked by proprietary authentication). It produces
**versioned, redacted, reproducible** `manual-lab` evidence; it never fakes a
verified status from a missing or auth-blocked session.

## Contents

- `checklists.json` — per-surface install/profile/session/capture steps for
  VS Code, Cursor, Cline, Roo, Kilo, Claude Desktop/Cowork, ChatGPT Desktop,
  Zed, Kiro, LM Studio, Warp, Windsurf Cascade, Goose, and Junie.
- `import_evidence.py` — `collect` runs the sensor against an isolated lab
  profile, validates expected bundle discovery + parsed session/event rows,
  and writes a sanitized evidence JSON (counts, slugs, versions, hash only; no
  raw paths/prompts/transcripts/scan output). `import` validates schema, hash,
  and privacy redaction, then updates `sensor/capabilities/verification_evidence.json`
  with `--write` (or prints a dry-run summary).
- `setup-windsurf-transcript-hook.py` + `windsurf-transcript-hook.py` —
  marker-managed Cascade `post_cascade_response_with_transcript` hook that
  stores transcripts under `~/.windsurf/transcripts/<trajectory>.jsonl` for
  the Windsurf adapter.
- `junie-auth-sandbox.md` — throwaway JetBrains auth sandbox checklist for
  Junie CLI lab runs.

## Workflow

```bash
# Build the sensor used by the kit (from repo root)
(cd sensor && go build -o ../aperture-sensor ./cmd/aperture-sensor)

# List surfaces/checklists
python3 scripts/verification-kit/import_evidence.py list

# Follow the surface checklist in checklists.json on a real host/profile.
# Use an isolated HOME/APPDATA (a disposable OS user or temp profile dir) and
# never use production credentials or paste real prompts/secrets.

# Capture: exits non-zero (writes nothing) unless the expected bundle was
# discovered and the sensor parsed at least one session/event row.
python3 scripts/verification-kit/import_evidence.py collect \
  --surface vscode --os darwin --home /path/to/lab-home \
  --sensor ./aperture-sensor --app-version 1.99.0 \
  --observed-path '~/Library/Application Support/Code/User/workspaceStorage' \
  --output lab-evidence-vscode-darwin.json

# Validate + preview, then apply to the manifest
python3 scripts/verification-kit/import_evidence.py import \
  --evidence lab-evidence-vscode-darwin.json
python3 scripts/verification-kit/import_evidence.py import \
  --evidence lab-evidence-vscode-darwin.json --write

# Regenerate coverage docs/contract/registry; commit the manifest + generated files
(cd sensor && go run ./cmd/gen-coverage -write && go test ./verification ./capabilities ./cmd/gen-coverage)
```

`import_evidence.py self-test` exercises hash/tamper/privacy checks and can be
run in CI or locally before capture day.

## Honest status rules

- GUI-only surfaces stay `unverified`/`partial` until a real host run produces
  a parsed session/event row and the expected path bundle resolves.
- If auth, cloud-only startup, encrypted storage, or a missing transcript hook
  prevents session creation, record the app version and blocker in notes and
  leave the status unverified/partial. Do not substitute synthetic fixtures for
  real-host evidence.
- Never commit raw prompts, transcripts, tool outputs, tokens, emails, or
  absolute private paths. The importer rejects unknown/raw fields and
  secret/path patterns; the manifest generator validates entries again.
- Windows GUI-only surfaces require a manual run on a real Windows host (or a
  dedicated self-hosted Windows VM lab). Never run PR code on private runners;
  lab evidence is captured manually/deliberately and imported via reviewable
  changes.
