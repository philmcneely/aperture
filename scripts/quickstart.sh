#!/usr/bin/env bash
# One-command first run: server + dashboard + optional synthetic fleet.
# `.env` holds non-secret settings only. Generated credentials/keys live in
# mode-0600 files under `.secrets/`, mounted read-only by Compose.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "Docker with Compose v2 is required: https://docs.docker.com/get-docker/" >&2
  exit 1
fi

env_value() {
  local key="$1"
  [[ -f .env ]] || return 0
  sed -n "s/^${key}=//p" .env | tail -1 | tr -d '\r'
}

upsert_env() {
  local key="$1" value="$2" tmp
  tmp="$(mktemp)"
  awk -v k="$key" -v v="$value" 'index($0, k "=") == 1 { print k "=" v; next } { print }' .env > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" .env
}

write_secret() {
  local name="$1" value="$2" tmp
  tmp="$(mktemp "$SECRETS_DIR/.${name}.XXXXXX")"
  printf '%s\n' "$value" > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$SECRETS_DIR/$name"
}

read_secret() {
  local name="$1"
  [[ -s "$SECRETS_DIR/$name" ]] || return 0
  cat "$SECRETS_DIR/$name"
}

random_hex() {
  local bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  else
    od -An -N"$bytes" -tx1 /dev/urandom | tr -d ' \n'
  fi
}

secret_file_for() {
  case "$1" in
    POSTGRES_PASSWORD) printf '%s\n' postgres_password ;;
    APERTURE_DB_URL) printf '%s\n' db_url ;;
    APERTURE_TOKENS) printf '%s\n' api_tokens ;;
    APERTURE_INGEST_PRIVATE_SEED) printf '%s\n' ingest_private_seed ;;
    APERTURE_CAPTURE_PUBLIC_KEY) printf '%s\n' capture_public_key ;;
    APERTURE_CAPTURE_PRIVATE_SEED) printf '%s\n' capture_private_seed ;;
    APERTURE_POLICY_SIGNING_SEED) printf '%s\n' policy_signing_seed ;;
    APERTURE_AUDIT_SIGNING_SEED) printf '%s\n' audit_signing_seed ;;
    APERTURE_HOST_POLICY) printf '%s\n' host_policy ;;
    APERTURE_SLACK_WEBHOOK_URL) printf '%s\n' slack_webhook_url ;;
    APERTURE_OIDC_CLIENT_SECRET) printf '%s\n' oidc_client_secret ;;
    APERTURE_ANTHROPIC_ADMIN_KEY) printf '%s\n' anthropic_admin_key ;;
    APERTURE_OPENAI_ADMIN_KEY) printf '%s\n' openai_admin_key ;;
    APERTURE_DEMO_TOKEN) printf '%s\n' demo_token ;;
    *) return 1 ;;
  esac
}

LEGACY_SECRET_KEYS=(
  POSTGRES_PASSWORD APERTURE_DB_URL APERTURE_TOKENS
  APERTURE_INGEST_PRIVATE_SEED APERTURE_CAPTURE_PUBLIC_KEY
  APERTURE_CAPTURE_PRIVATE_SEED APERTURE_POLICY_SIGNING_SEED
  APERTURE_AUDIT_SIGNING_SEED APERTURE_HOST_POLICY APERTURE_SLACK_WEBHOOK_URL
  APERTURE_OIDC_CLIENT_SECRET APERTURE_ANTHROPIC_ADMIN_KEY
  APERTURE_OPENAI_ADMIN_KEY APERTURE_DEMO_TOKEN
)

CONFIGURED_SECRETS_DIR="$(env_value APERTURE_SECRETS_DIR)"
SECRETS_DIR="${CONFIGURED_SECRETS_DIR:-.secrets}"
case "$SECRETS_DIR" in
  /*) ;;
  *) SECRETS_DIR="$ROOT/$SECRETS_DIR" ;;
esac
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
  upsert_env APERTURE_SECRETS_DIR "$SECRETS_DIR"
fi

# Migrate legacy quickstart settings once. Existing secret files always win.
for key in "${LEGACY_SECRET_KEYS[@]}"; do
  name="$(secret_file_for "$key")"
  if [[ ! -s "$SECRETS_DIR/$name" ]]; then
    value="$(env_value "$key")"
    [[ -z "$value" ]] || write_secret "$name" "$value"
  fi
done

if [[ ! -s "$SECRETS_DIR/postgres_password" ]]; then
  write_secret postgres_password "$(random_hex 24)"
fi
if [[ ! -s "$SECRETS_DIR/api_tokens" ]]; then
  write_secret api_tokens "$(random_hex 32)"
fi
if [[ ! -s "$SECRETS_DIR/db_url" ]]; then
  PG_PASSWORD="$(read_secret postgres_password)"
  write_secret db_url "postgres://aperture:${PG_PASSWORD}@postgres:5432/aperture"
fi

# Optional mounts still need a file because the loader resolves every
# configured _FILE pointer. Empty files mean "not configured".
for name in ingest_private_seed capture_public_key capture_private_seed policy_signing_seed \
  audit_signing_seed host_policy slack_webhook_url oidc_client_secret \
  anthropic_admin_key openai_admin_key aws_credentials \
  collector_server_public_key collector_public_key collector_signing_seed collector_sensor_public_keys collector_write_token collector_sensor_write_token collector_sensor_write_tokens collector_read_token; do
  if [[ ! -e "$SECRETS_DIR/$name" ]]; then : > "$SECRETS_DIR/$name"; fi
  chmod 600 "$SECRETS_DIR/$name"
done
chmod 600 "$SECRETS_DIR"/*

upsert_env APERTURE_UID "$(id -u)"
upsert_env APERTURE_GID "$(id -g)"

# Remove any legacy secret values from .env after they have been migrated.
TMP="$(mktemp)"
grep -vE '^(POSTGRES_PASSWORD|APERTURE_DB_URL|APERTURE_TOKENS|APERTURE_INGEST_PRIVATE_SEED|APERTURE_CAPTURE_PUBLIC_KEY|APERTURE_CAPTURE_PRIVATE_SEED|APERTURE_POLICY_SIGNING_SEED|APERTURE_AUDIT_SIGNING_SEED|APERTURE_HOST_POLICY|APERTURE_SLACK_WEBHOOK_URL|APERTURE_OIDC_CLIENT_SECRET|APERTURE_ANTHROPIC_ADMIN_KEY|APERTURE_OPENAI_ADMIN_KEY|APERTURE_DEMO_TOKEN)=' .env > "$TMP" || true
chmod 600 "$TMP"
mv "$TMP" .env

echo "Building the Aperture server image…"
docker compose build server

if [[ ! -s "$SECRETS_DIR/ingest_private_seed" ]]; then
  echo "Generating the ML-KEM-1024 ingest keypair…"
  KEYS="$(docker compose run --rm --no-deps --entrypoint node server dist/cli/main.js ingest keygen)"
  PRIVATE="$(printf '%s\n' "$KEYS" | sed -n 's/^APERTURE_INGEST_PRIVATE_SEED=//p')"
  PUBLIC="$(printf '%s\n' "$KEYS" | sed -n 's/^APERTURE_INGEST_PUBLIC_KEY=//p')"
  if [[ -z "$PRIVATE" || -z "$PUBLIC" ]]; then
    echo "Key generation failed; refusing to continue." >&2
    exit 1
  fi
  write_secret ingest_private_seed "$PRIVATE"
  upsert_env APERTURE_INGEST_PUBLIC_KEY "$PUBLIC"
  echo "Ingest private seed written to $SECRETS_DIR/ingest_private_seed (mode 0600)."
fi

echo "Starting Postgres + Aperture server with mounted secret files…"
docker compose up -d --wait server

TOKEN="$(read_secret api_tokens | head -1 | cut -d, -f1 | tr -d '\r')"
DASHBOARD_TOKEN="$(read_secret demo_token)"
if grep -q '^APERTURE_DEMO=1[[:space:]]*$' .env; then
  echo "Seeding a synthetic fleet (explicit demo data; idempotent)…"
  docker compose exec -T server node dist/cli/main.js demo seed
  if [[ -z "$DASHBOARD_TOKEN" ]]; then
    echo "Minting a human dashboard token…"
    TOKEN_OUT="$(docker compose exec -T server node dist/cli/main.js demo token)"
    MINTED="$(printf '%s\n' "$TOKEN_OUT" | sed -n 's/^APERTURE_DEMO_TOKEN=//p' | tail -1)"
    if [[ -n "$MINTED" ]]; then
      write_secret demo_token "$MINTED"
      DASHBOARD_TOKEN="$MINTED"
    fi
  fi
fi
[[ -n "$DASHBOARD_TOKEN" ]] || DASHBOARD_TOKEN="$TOKEN"

PORT="$(env_value APERTURE_PORT)"
PORT="${PORT:-8788}"
URL="http://127.0.0.1:${PORT}/app"
PUBLIC_KEY="$(env_value APERTURE_INGEST_PUBLIC_KEY)"

cat <<EOF

Aperture is ready:
  Dashboard: $URL
  Dashboard token: $DASHBOARD_TOKEN
  Sensor token: $TOKEN

Enter the dashboard token at the login screen. Point a sensor with:
  APERTURE_SERVER_URL=http://127.0.0.1:${PORT}
  APERTURE_TOKEN=${TOKEN}
  APERTURE_INGEST_PUBLIC_KEY=${PUBLIC_KEY}

Secret files: $SECRETS_DIR (host mode 0600; container environment has no values).
Demo data is synthetic. Set APERTURE_DEMO=0 before a real deployment.
EOF

if [[ "${1:-}" != "--no-open" ]]; then
  if command -v open >/dev/null 2>&1; then
    open "$URL"
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$URL" >/dev/null 2>&1 || true
  fi
fi
