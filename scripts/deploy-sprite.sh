#!/usr/bin/env bash
set -euo pipefail

# Deploy AgentTaint Sprite to a Fly.io Sprite (Sprites 2).
# Prerequisites:
#   1. Install flyctl: https://fly.io/docs/flyctl/install/
#   2. Authenticate: fly auth login
#
# AGENTTAINT_DEPLOY_MODE=demo (default): public dashboard with simulated
#   scenarios, plus read-only checks of any real Sprites Connectors.
# AGENTTAINT_DEPLOY_MODE=live: the whole dashboard uses real Sprites Connectors.
#   The dashboard has no login, so the URL is private in this mode.

cd "$(dirname "${BASH_SOURCE[0]}")/.."

SPRITE_NAME="${SPRITE_NAME:-agenttaint-ops}"
TARGET_REPO="${AGENTTAINT_TARGET_REPO:-Marouane2005/agenttaint-sprite}"
DEPLOY_MODE="${AGENTTAINT_DEPLOY_MODE:-demo}"
APP_DIR=/home/sprite/agenttaint-sprite

if [[ "$DEPLOY_MODE" != "demo" && "$DEPLOY_MODE" != "live" ]]; then
  echo "Error: AGENTTAINT_DEPLOY_MODE must be demo or live." >&2
  exit 1
fi

if ! command -v fly >/dev/null 2>&1; then
  if [[ -x "$HOME/.fly/bin/fly" ]]; then
    export PATH="$HOME/.fly/bin:$PATH"
  else
    echo "Error: flyctl is not installed. Install from https://fly.io/docs/flyctl/install/" >&2
    exit 1
  fi
fi
command -v python3 >/dev/null 2>&1 || { echo "Error: python3 is required locally." >&2; exit 1; }

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

run_remote() {
  fly sprites exec -s "$SPRITE_NAME" --no-port-forward "$@"
}


echo "[1/5] Creating or reusing Fly.io Sprite: $SPRITE_NAME"
fly sprites list --json > "$TMP_DIR/sprites.json"
if python3 - "$TMP_DIR/sprites.json" "$SPRITE_NAME" <<'PY'
import json, sys
sprites = json.load(open(sys.argv[1])).get("sprites") or []
sys.exit(0 if any(s.get("name") == sys.argv[2] for s in sprites) else 1)
PY
then
  echo "Reusing existing Sprite $SPRITE_NAME."
else
  fly sprites create "$SPRITE_NAME" --skip-console \
    --max-cpus 1 --max-ram-gb 1 --idle-timeout 1m \
    --label app:agenttaint-sprite </dev/null
  fly sprites spend-limit set "$SPRITE_NAME" 1
fi
fly sprites config update "$SPRITE_NAME" --auto-idle --idle-timeout 1m

echo "[2/5] Syncing source tree to Sprite $APP_DIR"
# Archive only build files, never local credentials, databases or demo media.
tar -czf "$TMP_DIR/source.tgz" pyproject.toml README.md LICENSE \
  $(find src/agenttaint_sprite -type f \( -name '*.py' -o -name '*.html' -o -name '*.css' -o -name '*.js' \) | sort)
run_remote --stdin --timeout 2m -- bash -c \
  'set -e; mkdir -p /home/sprite/agenttaint-sprite /home/sprite/agenttaint-data; tar -xzf - -C /home/sprite/agenttaint-sprite' \
  < "$TMP_DIR/source.tgz"

echo "[3/5] Installing Python dependencies inside Sprite"
run_remote --stdin --timeout 10m -- bash -s <<'REMOTE'
set -euo pipefail
export PATH="/usr/local/bin:$HOME/.local/bin:$PATH"
cd /home/sprite/agenttaint-sprite
if command -v uv >/dev/null 2>&1; then
  if [[ ! -x .venv/bin/python ]]; then
    uv venv --python 3.13 .venv
  fi
  uv pip install --python .venv/bin/python --reinstall-package agenttaint-sprite .
  uv cache clean
else
  if [[ ! -x .venv/bin/python ]]; then
    python3 -m venv .venv
  fi
  .venv/bin/pip install --no-cache-dir .
  .venv/bin/pip install --no-cache-dir --no-deps --force-reinstall .
fi
.venv/bin/agenttaint-sprite check-env --strict
REMOTE

echo "[4/5] Discovering Sprites Connectors and starting service on port 8080"
if ! fly sprites connectors list -s "$SPRITE_NAME" --json > "$TMP_DIR/connectors.json" 2>/dev/null; then
  echo "Warning: could not list Sprites Connectors; continuing without live connector discovery." >&2
  echo '{"connections":[]}' > "$TMP_DIR/connectors.json"
fi

TARGET_REPO="$TARGET_REPO" DEPLOY_MODE="$DEPLOY_MODE" python3 - "$TMP_DIR" <<'PY'
import json, os, re, sys
d = sys.argv[1]
connections = json.load(open(d + "/connectors.json")).get("connections") or []

def discover(providers):
    for provider in providers:
        for c in connections:
            if c.get("provider") != provider:
                continue
            if provider == "custom_api":
                info = c.get("provider_info") or {}
                if (info.get("base_api_url") or "").rstrip("/") != "https://api.github.com":
                    continue
            return c
    return {}

gh = discover(["github", "custom_api"])
op = discover(["openrouter"])
gh_id = os.environ.get("SPRITE_GITHUB_CONNECTION_ID") or gh.get("id") or ""
op_id = os.environ.get("SPRITE_OPENROUTER_CONNECTION_ID") or op.get("id") or ""

gh_provider = os.environ.get("SPRITE_GITHUB_PROVIDER") or "github"
if not os.environ.get("SPRITE_GITHUB_PROVIDER"):
    for c in connections:
        if c.get("id") == gh_id and c.get("provider") == "custom_api":
            gh_provider = "custom_api"
if gh_provider not in ("github", "custom_api"):
    sys.exit("Error: SPRITE_GITHUB_PROVIDER must be github or custom_api.")

mode = os.environ["DEPLOY_MODE"]
if mode == "live" and not (gh_id or op_id):
    sys.exit("Error: live mode requires at least one available Sprites Connector.")

values = {
    "SPRITE_GITHUB_CONNECTION_ID": gh_id or "gh-personal-ops",
    "SPRITE_OPENROUTER_CONNECTION_ID": op_id or "or-triage-model",
    "SPRITE_GITHUB_PROVIDER": gh_provider,
    "AGENTTAINT_TARGET_REPO": os.environ["TARGET_REPO"],
}
for k, v in values.items():
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", v):
        sys.exit("Error: invalid value for " + k + ".")
values.update({
    "SPRITE_GATEWAY_MODE": "local" if mode == "demo" else "sprites2",
    "AGENTTAINT_DB_PATH": "/home/sprite/agenttaint-data/agenttaint-sprite.db",
    "AGENTTAINT_LIVE_GITHUB_CONNECTION_ID": gh_id,
    "AGENTTAINT_LIVE_OPENROUTER_CONNECTION_ID": op_id,
    "PYTHONUNBUFFERED": "1",
})

print("GitHub connector: " + (gh_id or "not configured"))
print("OpenRouter connector: " + (op_id or "not configured"))
with open(d + "/env", "w") as f:
    for k, v in values.items():
        f.write(k + "=" + v + "\0")
PY

SERVICE_ARGS=()
while IFS= read -r -d '' item; do
  SERVICE_ARGS+=(--env "$item")
done < "$TMP_DIR/env"

COMMAND=(
  "$APP_DIR/.venv/bin/agenttaint-sprite" serve
  --host 0.0.0.0 --port 8080
)
if [[ "$DEPLOY_MODE" == "demo" ]]; then
  COMMAND+=(--local-gateway)
fi

# Keep live dashboards private because the dashboard itself has no login.
if [[ "$DEPLOY_MODE" == "live" ]]; then
  fly sprites config update "$SPRITE_NAME" --url-auth sprite
fi

fly sprites services register "$SPRITE_NAME" http \
  --port 8080 --protocol http --restart always --state running \
  --cwd "$APP_DIR" \
  --description "AgentTaint Sprite" \
  "${SERVICE_ARGS[@]}" \
  -- "${COMMAND[@]}"

# Ensure a redeployment runs the newly installed code.
fly sprites services restart "$SPRITE_NAME" http

for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if run_remote --no-stdin --timeout 30s -- curl -fsS -m 5 http://127.0.0.1:8080/api/health 2>/dev/null; then
    echo
    break
  fi
  if [[ "$attempt" == 10 ]]; then
    echo "Error: service did not become healthy." >&2
    fly sprites services logs "$SPRITE_NAME" http --no-tail >&2 || true
    exit 1
  fi
  sleep 2
done

echo "[5/5] Exposing Sprite HTTP URL"
if [[ "$DEPLOY_MODE" == "demo" ]]; then
  fly sprites config update "$SPRITE_NAME" --url-auth public
fi
PUBLIC_URL="$(fly sprites url "$SPRITE_NAME" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["url"])')"
if [[ "$DEPLOY_MODE" == "demo" ]]; then
  curl -fsS --retry 5 --retry-delay 2 --retry-all-errors -m 30 "$PUBLIC_URL/api/health"
  echo
fi

echo "Deployment complete ($DEPLOY_MODE mode): $PUBLIC_URL"
echo "The Sprite pauses automatically when idle and resumes on incoming requests."
