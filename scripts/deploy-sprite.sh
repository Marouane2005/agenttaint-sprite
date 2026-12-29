#!/usr/bin/env bash
set -euo pipefail

# Deploy AgentTaint Sprite to a Fly.io Sprite (Sprites 2).
# Prerequisites:
#   1. Install flyctl: https://fly.io/docs/flyctl/install/
#   2. Authenticate: fly auth login
#   3. Configure Sprites Connectors in your Fly.io dashboard (GitHub + OpenRouter)
#      so upstream API tokens stay off the Sprite filesystem and environment.

SPRITE_NAME="${SPRITE_NAME:-agenttaint-ops}"
GITHUB_CONN_ID="${SPRITE_GITHUB_CONNECTION_ID:-gh-personal-ops}"
OPENROUTER_CONN_ID="${SPRITE_OPENROUTER_CONNECTION_ID:-or-triage-model}"
TARGET_REPO="${AGENTTAINT_TARGET_REPO:-Marouane2005/agenttaint-sprite}"

if ! command -v fly >/dev/null 2>&1; then
  echo "Error: flyctl is not installed. Install from https://fly.io/docs/flyctl/install/" >&2
  exit 1
fi

echo "[1/5] Creating or reusing Fly.io Sprite: ${SPRITE_NAME}"
fly sprites create "${SPRITE_NAME}" || echo "Sprite ${SPRITE_NAME} already exists; continuing."

echo "[2/5] Packaging and syncing source tree to Sprite /workspace/agenttaint-sprite"
tar --exclude='.git' --exclude='.venv' --exclude='__pycache__' --exclude='*.db' -czf - . \
  | fly sprites exec -s "${SPRITE_NAME}" -- bash -lc 'mkdir -p /workspace/agenttaint-sprite /data && tar -xzf - -C /workspace/agenttaint-sprite'

echo "[3/5] Bootstrapping Python virtual environment inside Sprite"
fly sprites exec -s "${SPRITE_NAME}" -- bash -lc '
  set -e
  cd /workspace/agenttaint-sprite
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install .
  .venv/bin/agenttaint-sprite check-env
'

echo "[4/5] Starting AgentTaint Sprite service on port 8080 (Sprites 2 internal gateway)"
fly sprites exec -s "${SPRITE_NAME}" -- bash -lc "
  nohup env \
    SPRITE_GATEWAY_MODE=sprites2 \
    SPRITE_GITHUB_CONNECTION_ID=${GITHUB_CONN_ID} \
    SPRITE_OPENROUTER_CONNECTION_ID=${OPENROUTER_CONN_ID} \
    AGENTTAINT_TARGET_REPO=${TARGET_REPO} \
    AGENTTAINT_DB_PATH=/data/agenttaint-sprite.db \
    /workspace/agenttaint-sprite/.venv/bin/agenttaint-sprite serve --host 0.0.0.0 --port 8080 \
    >/data/agenttaint-sprite.log 2>&1 &
  sleep 2
  curl -fsS http://127.0.0.1:8080/api/health
"

echo "[5/5] Exposing Sprite HTTP URL"
fly sprites url "${SPRITE_NAME}"

echo ""
echo "Deployment complete. Next steps in the Fly.io Sprites Connector dashboard:"
echo "  - Attach GitHub connector ID:     ${GITHUB_CONN_ID} (deny-by-default; allow target repo issues/pulls)"
echo "  - Attach OpenRouter connector ID: ${OPENROUTER_CONN_ID} (allow POST /api/v1/chat/completions)"
echo "  - Verify zero API keys exist in the Sprite environment on the dashboard."
