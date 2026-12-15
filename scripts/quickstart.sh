#!/usr/bin/env bash
# One-command first run: server + dashboard + optional synthetic fleet.
# Secrets are written to .env (gitignored, chmod 600); use a vault in
# production and replace the demo password/token.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "Docker with Compose v2 is required: https://docs.docker.com/get-docker/" >&2
  exit 1
fi

if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
  echo "Created .env (gitignored; chmod 600)."
fi

echo "Building the Aperture server image…"
docker compose build server

if ! grep -q '^APERTURE_INGEST_PRIVATE_SEED=..*' .env; then
  echo "Generating the ML-KEM-1024 ingest keypair…"
  KEYS="$(docker compose run --rm --no-deps --entrypoint node server dist/cli/main.js ingest keygen)"
  PRIVATE="$(printf '%s\n' "$KEYS" | sed -n 's/^APERTURE_INGEST_PRIVATE_SEED=//p')"
  PUBLIC="$(printf '%s\n' "$KEYS" | sed -n 's/^APERTURE_INGEST_PUBLIC_KEY=//p')"
  if [[ -z "$PRIVATE" || -z "$PUBLIC" ]]; then
    echo "Key generation failed; refusing to continue." >&2
    exit 1
  fi
  TMP="$(mktemp)"
  grep -vE '^APERTURE_INGEST_(PRIVATE_SEED|PUBLIC_KEY)=' .env > "$TMP" || true
  printf 'APERTURE_INGEST_PRIVATE_SEED=%s\n' "$PRIVATE" >> "$TMP"
  printf 'APERTURE_INGEST_PUBLIC_KEY=%s\n' "$PUBLIC" >> "$TMP"
  mv "$TMP" .env
  chmod 600 .env
  echo "Ingest keypair written to .env (private seed stays on this host; vault it in production)."
fi

echo "Starting Postgres + Aperture server…"
docker compose up -d --wait server

TOKEN="$(sed -n 's/^APERTURE_TOKENS=//p' .env | head -1 | cut -d, -f1 | tr -d '\r')"
DASHBOARD_TOKEN="$(sed -n 's/^APERTURE_DEMO_TOKEN=//p' .env | head -1 | tr -d '\r')"
if [[ -z "$DASHBOARD_TOKEN" ]]; then
  DASHBOARD_TOKEN="$TOKEN"
fi
if grep -q '^APERTURE_DEMO=1' .env; then
  echo "Seeding a synthetic fleet (explicit demo data; idempotent)…"
  docker compose exec -T server node dist/cli/main.js demo seed
  if ! grep -q '^APERTURE_DEMO_TOKEN=..*' .env; then
    echo "Minting a human dashboard token…"
    TOKEN_OUT="$(docker compose exec -T server node dist/cli/main.js demo token)"
    MINTED="$(printf '%s\n' "$TOKEN_OUT" | sed -n 's/^APERTURE_DEMO_TOKEN=//p' | tail -1)"
    if [[ -n "$MINTED" ]]; then
      TMP="$(mktemp)"
      grep -v '^APERTURE_DEMO_TOKEN=' .env > "$TMP" || true
      printf 'APERTURE_DEMO_TOKEN=%s\n' "$MINTED" >> "$TMP"
      mv "$TMP" .env
      chmod 600 .env
      DASHBOARD_TOKEN="$MINTED"
    fi
  fi
fi

PORT="$(sed -n 's/^APERTURE_PORT=//p' .env | head -1 | tr -d '\r')"
PORT="${PORT:-8788}"
URL="http://127.0.0.1:${PORT}/app"

cat <<EOF

Aperture is ready:
  Dashboard: $URL
  Dashboard token: $DASHBOARD_TOKEN
  Sensor token: $TOKEN

Enter the dashboard token at the login screen. Point a sensor with:
  APERTURE_SERVER_URL=http://127.0.0.1:${PORT}
  APERTURE_TOKEN=${TOKEN}
  APERTURE_INGEST_PUBLIC_KEY=$(sed -n 's/^APERTURE_INGEST_PUBLIC_KEY=//p' .env | head -1 | tr -d '\r')

Demo data is synthetic. Set APERTURE_DEMO=0 before a real deployment.
EOF

if [[ "${1:-}" != "--no-open" ]]; then
  if command -v open >/dev/null 2>&1; then
    open "$URL"
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$URL" >/dev/null 2>&1 || true
  fi
fi
