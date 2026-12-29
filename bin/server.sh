#!/usr/bin/env bash
# Server mode: build and start the whole stack with Docker Compose.
# Needs a filled-in .env (see .env.example). Secret values are never printed.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

HEALTH_URL="http://127.0.0.1:8000/health"

fail() {
  echo "$1" >&2
  exit 1
}

[ -f .env ] || fail "No .env file. Copy .env.example to .env and fill in the GitHub App values."
command -v docker >/dev/null 2>&1 || fail "Docker is not installed."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is not available."

echo "Building and starting Tessera..."
docker compose --env-file .env -f docker/compose.yml up -d --build

echo "Waiting for the engine to answer..."
healthy=no
for _ in $(seq 1 60); do
  if curl -fsS "$HEALTH_URL" >/dev/null 2>&1; then
    healthy=yes
    break
  fi
  sleep 2
done
[ "$healthy" = yes ] || fail "The engine did not start. Look at: docker compose -f docker/compose.yml logs engine"

dashboard="${DASHBOARD_URL:-}"
if [ -z "$dashboard" ]; then
  dashboard="$(grep '^DASHBOARD_URL=' .env | cut -d= -f2- || true)"
fi

cat <<INFO

Tessera is running.
  Dashboard: ${dashboard:-http://127.0.0.1:3001}
  Engine:    $HEALTH_URL

GitHub sign-in needs DASHBOARD_URL set to the public address, and the same
address plus /api/auth/callback registered in the GitHub App.
INFO
