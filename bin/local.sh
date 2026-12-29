#!/usr/bin/env bash
set -euo pipefail

# Run Tessera on your own machine: no Docker, no GitHub, no sign-in.
# Open the dashboard, pick a folder, and it is checked with the scanners
# installed here (gitleaks, semgrep, trivy). Checks against a running app
# (DAST) need Docker and do not run in this mode.
#
#   bin/local.sh                  scanners only
#   LOCAL_MODEL=1 bin/local.sh    plus AI triage by a local model (LM Studio)
#   LOCAL_MODEL=ollama bin/local.sh   the same with Ollama
#
# See docs/local-mode.md. Secrets are generated per run and never written to disk.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API_PORT="${API_PORT:-8010}"
WEB_PORT="${WEB_PORT:-3001}"

mkdir -p "$ROOT/.local"

# LOCAL_MODEL points the analysis agent at an OpenAI-compatible server on this
# machine instead of a hosted provider. Override any value as needed.
case "${LOCAL_MODEL:-0}" in
  1 | lmstudio)
    export AGENT_BASE_URL="${AGENT_BASE_URL:-http://127.0.0.1:1234/v1}"
    export AGENT_MODEL="${AGENT_MODEL:-qwen2.5-coder-14b-instruct}"
    ;;
  ollama)
    export AGENT_BASE_URL="${AGENT_BASE_URL:-http://127.0.0.1:11434/v1}"
    export AGENT_MODEL="${AGENT_MODEL:-qwen2.5-coder:14b}"
    ;;
esac
if [ "${LOCAL_MODEL:-0}" != "0" ]; then
  export AGENT_PROVIDER="${AGENT_PROVIDER:-local}"
  export AGENT_ALLOWED_MODELS="${AGENT_ALLOWED_MODELS:-$AGENT_PROVIDER:$AGENT_MODEL}"
  export AGENT_API_KEY="${AGENT_API_KEY:-local}"
  export AGENT_RESPONSE_FORMAT="${AGENT_RESPONSE_FORMAT:-none}"
  export AGENT_TIMEOUT_SECONDS="${AGENT_TIMEOUT_SECONDS:-300}"
  export TESSERA_AGENT_SCAN_PLANNING="${TESSERA_AGENT_SCAN_PLANNING:-false}"
fi

# trivy downloads its vulnerability database from a container registry and
# reads Docker's config to do it. A config left behind by an uninstalled Docker
# Desktop names a credential helper that no longer exists, and the download
# fails. In that case give the scanners an empty Docker config instead.
if [ -f "$HOME/.docker/config.json" ] \
  && grep -q '"credsStore"' "$HOME/.docker/config.json" \
  && ! command -v "docker-credential-$(sed -n 's/.*"credsStore"[^"]*"\([^"]*\)".*/\1/p' "$HOME/.docker/config.json" | head -1)" >/dev/null 2>&1; then
  mkdir -p "$ROOT/.local/docker-config"
  export DOCKER_CONFIG="$ROOT/.local/docker-config"
fi

# First run: install what the two apps need.
if [ ! -x "$ROOT/engine/.venv/bin/python" ]; then
  echo "Setting up the Python environment (first run)..."
  python3 -m venv "$ROOT/engine/.venv"
  "$ROOT/engine/.venv/bin/pip" install --quiet -r "$ROOT/engine/requirements.txt"
fi
if [ ! -d "$ROOT/web/node_modules" ]; then
  echo "Installing dashboard packages (first run)..."
  (cd "$ROOT/web" && npm install --no-audit --no-fund)
fi

export AUTH_SECRET="$(openssl rand -hex 32)"
export TESSERA_SETTINGS_TOKEN="$(openssl rand -hex 32)"
export TESSERA_LOCAL_MODE=true

(
  cd "$ROOT/engine"
  DATABASE_URL="sqlite:///$ROOT/.local/tessera.db" \
  TESSERA_QUEUE_ENABLED=false \
  TESSERA_SCAN_WORKSPACE="$ROOT/.local/scans" \
  TESSERA_ENV=development \
  CORS_ORIGINS="http://localhost:$WEB_PORT" \
  exec .venv/bin/python -m uvicorn tessera.server:app --host 127.0.0.1 --port "$API_PORT"
) &
API_PID=$!
trap 'kill "$API_PID" 2>/dev/null || true' EXIT

cd "$ROOT/web"
TESSERA_ENGINE_URL="http://127.0.0.1:$API_PORT" \
NEXT_PUBLIC_API_URL="http://127.0.0.1:$API_PORT" \
DASHBOARD_URL="http://localhost:$WEB_PORT" \
npx next dev -p "$WEB_PORT"
