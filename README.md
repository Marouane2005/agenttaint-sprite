# AgentTaint Sprite

A personal security and repository operations agent built for **Fly.io Sprites 2** and **Sprites Connectors**, protected by the **AgentTaint** provenance firewall (`agenttaint==1.0.2`).

## Problem

Running an autonomous personal operations agent against GitHub and LLM APIs creates two distinct failure modes:

1. **Credential exposure**: Storing `GITHUB_TOKEN` or `OPENROUTER_API_KEY` inside the runtime environment means any compromised process or leaked shell output compromises the keys.
2. **Confused-deputy attacks**: Even when credentials are kept outside the runtime behind a proxy, untrusted data (a GitHub issue body, PR comment, or external web page) can inject instructions that coerce the agent into misusing its *authorized* connector endpoints (exfiltrating data, opening unauthorized PRs, or traversing repository paths).

**AgentTaint Sprite** solves both with a strict two-layer defense:

```
                         Fly.io Sprite (Hardware-Isolated Linux VM)
┌────────────────────────────────────────────────────────────────────────────┐
│                                                                            │
│   Owner Task / Dashboard (port 8080)                                       │
│          │                                                                 │
│          ▼                                                                 │
│   ┌────────────────────────────────────────────────────────────────────┐   │
│   │  Layer 2: AgentTaint v1.0.2 Provenance Firewall                    │   │
│   │   • ProvenanceRegistry (USER / TRUSTED_TOOL / UNTRUSTED_TOOL)      │   │
│   │   • ReconstructionEngine (lexical taint lineage on call arguments) │   │
│   │   • CedarProvenancePolicy (ALLOW / CONFIRM / BLOCK)                │   │
│   │   • Persistent SQLite WAL Audit Log + Human Approval Queue         │   │
│   └──────────────────────────────┬─────────────────────────────────────┘   │
│                                  │ ALLOW (or human-approved CONFIRM)       │
│                                  ▼                                         │
│   ┌────────────────────────────────────────────────────────────────────┐   │
│   │  Layer 1: SpritesConnectorClient                                   │   │
│   │   • Zero API keys in Sprite env (verified continuously)            │   │
│   │   • Strict path-traversal & header-hygiene guards                  │   │
│   │   • Deny-by-default (provider, method, path) allowlist             │   │
│   └──────────────────────────────┬─────────────────────────────────────┘   │
│                                  │ http://sprite.internal/v1/gateway/...   │
└──────────────────────────────────┼─────────────────────────────────────────┘
                                   ▼
                 Fly.io Sprites Connector Gateway
          (Credentials injected off-Sprite; deny-by-default)
                 ├── GitHub Connector (scoped repo)
                 ├── OpenRouter Connector (chat completions)
                 └── HTTP Connector (security advisories)
```

## What's Pre-Existing vs. Built for Fly.io Hack-mas 2026

- **Pre-existing library**: `agenttaint==1.0.2` on PyPI (`agenttaint-core`, `agenttaint-provenance`, `agenttaint-reconstruction`, `agenttaint-policy`) provides the general-purpose provenance graph, lexical argument reconstruction engine, and Cedar policy evaluator.
- **New for Fly.io Hack-mas 2026 (this repository)**:
  - `SpritesConnectorClient` (`src/agenttaint_sprite/connector.py`) supporting Sprites 2 (`http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>`) and Sprites 1 (`https://api.sprites.dev/v1/gateway/<provider>/<connection_id>/<path>`), deny-by-default allowlists, path-traversal guards, header hygiene, and zero-secret environment auditing.
  - `SpriteProvenanceFirewall` (`src/agenttaint_sprite/firewall.py`) bridging AgentTaint v1.0.2 with Sprites Connector policies, prompt-injection/exfiltration detection, and persistent SQLite WAL audit + confirmation queue storage across Sprite sleep/wake cycles.
  - `SpriteSecurityAgent` (`src/agenttaint_sprite/agent.py`) with repository issue triage, PR security scanning, dependency advisory checks, and 4 interactive red-team scenarios.
  - `local_gateway.py` — a full local Sprites Connector gateway emulator (`--local-gateway`) for offline end-to-end verification without live Fly credentials.
  - Monochrome FastAPI web dashboard (`src/agenttaint_sprite/server.py` + `static/`) with live provenance feed, confirmation queue (Approve / Deny), connector policy viewer, and attack simulator.
  - Fly.io Sprite deployment script (`scripts/deploy-sprite.sh`), `Dockerfile`, CLI (`agenttaint-sprite`), and automated `pytest` suite.

## Quickstart (Local with Embedded Sprites Connector Gateway Emulator)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Verify zero upstream API secrets are present in the environment
agenttaint-sprite check-env --local-gateway

# Run all 4 benign & red-team scenarios in the terminal
agenttaint-sprite demo

# Launch the web dashboard + local Sprites Connector gateway emulator on port 8080
agenttaint-sprite serve --local-gateway --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080` in your browser.

## Deploying to Fly.io Sprites 2

1. Install [`flyctl`](https://fly.io/docs/flyctl/install/) and authenticate:
   ```bash
   fly auth login
   ```
2. In your Fly.io dashboard, configure **Sprites Connectors** (so API keys never enter the Sprite):
   - **GitHub connector** (connection ID: `gh-personal-ops`): deny-by-default; allow scoped `GET/POST` on your target repository's issues, pulls, and manifests.
   - **OpenRouter connector** (connection ID: `or-triage-model`): allow `POST /api/v1/chat/completions`.
3. Deploy the Sprite:
   ```bash
   SPRITE_NAME=agenttaint-ops \
   AGENTTAINT_TARGET_REPO=Marouane2005/agenttaint-sprite \
   ./scripts/deploy-sprite.sh
   ```

## REST API Reference

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Monochrome web dashboard |
| `GET` | `/api/health` | Service health, gateway mode, and zero-secret check |
| `GET` | `/api/status` | Full connector policy, env hygiene report, stats, and scenario list |
| `GET` | `/api/events` | Live provenance & Cedar decision audit feed |
| `GET` | `/api/approvals` | Pending and resolved confirmation queue items |
| `POST` | `/api/approvals/{id}/approve` | Approve and execute a queued connector write |
| `POST` | `/api/approvals/{id}/deny` | Deny a queued connector write |
| `POST` | `/api/scenarios/{id}/run` | Run one of the 4 built-in benign / attack scenarios |
| `POST` | `/api/tasks/pr-scan` | Run a pull request security diff scan via GitHub connector |

## Running Tests

```bash
pytest -v
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
