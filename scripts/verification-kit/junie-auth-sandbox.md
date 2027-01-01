# Junie CLI auth-sandbox checklist

Junie CLI only creates `~/.junie/sessions/<session-id>/events.jsonl` after an
authenticated session. Use this checklist to try the keyless local-model stub
first, then a throwaway JetBrains auth sandbox if the CLI requires proprietary
authentication. Never use production JetBrains credentials or a shared account.

## Safety boundaries

- Run on a disposable OS user or isolated lab `HOME`/`JUNIE_HOME`; point
  `HOME`, `USERPROFILE`, `APPDATA`, and `LOCALAPPDATA` at the lab directory.
- Unset `JUNIE_*` credential/token variables from the parent environment and do
  not paste credentials into shell history, files under the repo, or prompts.
- Do not commit the lab HOME. Capture only the sanitized summary produced by
  `scripts/verification-kit/import_evidence.py`.
- If a corporate/cloud policy or license gate blocks startup, stop and record
  the blocker + CLI version; keep Junie `unverified`.

## Attempt 1 — keyless local model stub

1. Export `JUNIE_HOME=<LAB_HOME>/.junie` and no cloud API keys.
2. Start the local loopback model stub from the repo (supports OpenAI/Anthropic/
   Gemini wire formats):
   ```bash
   python3 scripts/probe_model_stub.py --port 18795 --report stub-report.json
   ```
3. Point Junie's OpenAI-compatible base URL at `http://127.0.0.1:18795/v1`
   using its documented config/env override (if supported by the installed
   version) and run one minimal prompt.
4. If launch/auth is rejected before a session is created, record the version
   and error category; do not create fake session files. Proceed to Attempt 2
   only if you have an authorized throwaway JetBrains account sandbox.

## Attempt 2 — throwaway JetBrains auth sandbox

1. Create/obtain a dedicated test JetBrains account or sandbox tenant approved
   for verification; use the lowest available license/trial.
2. Sign in through the CLI under the isolated HOME, run one minimal prompt
   (for example "Reply OK"), and wait for completion.
3. Quit Junie and confirm `$JUNIE_HOME/sessions/<session-id>/events.jsonl`
   exists. Remove any credential/cache files from the lab capture before
   running the importer (never include them in artifacts).
4. Capture:
   ```bash
   python3 scripts/verification-kit/import_evidence.py collect \
     --surface junie --os <darwin|linux|windows> --home "$LAB_HOME" \
     --sensor ./aperture-sensor --app-version <version> \
     --observed-path '${JUNIE_HOME:-~/.junie}/sessions' \
     --output lab-evidence-junie-<os>.json
   ```
5. Import only if `collect` reports parsed session/event rows and the expected
   bundle resolved; otherwise keep `unverified` with the blocker/version.

## Recording blockers

Keep blocker notes content-free: CLI version, OS, startup/auth category (for
example "auth required before session store creation"), and what was tried
(keyless stub / sandbox account). Do not record account emails, tokens, or raw
CLI output.
