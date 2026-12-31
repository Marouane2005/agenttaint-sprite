# AgentTaint Sprite

A personal security and repository operations agent built for **Fly.io Sprites 2** and **Sprites Connectors**, protected by the **AgentTaint** provenance firewall (`agenttaint==1.0.2`).

Built on [AgentTaint](https://github.com/Marouane2005/AgentTaint), the open-source MCP tool-call firewall with **2,000+ PyPI downloads** ([PyPI](https://pypi.org/project/agenttaint/)). If this is useful, star the main repo.

- **Live Sprite demo:** [https://agenttaint-ops-casfk.sprites.app](https://agenttaint-ops-casfk.sprites.app) · [Health](https://agenttaint-ops-casfk.sprites.app/api/health) · [Live connector checks](https://agenttaint-ops-casfk.sprites.app/api/connectors)
- **AgentTaint live demo:** [https://agenttaint-demo.onrender.com](https://agenttaint-demo.onrender.com) (may take up to a minute to wake)
- **Full AgentTaint kernel:** [AgentTaint v2](https://github.com/Marouane2005/AgentTaint/tree/v2)

The public Sprite demo runs its interactive scenarios against the embedded gateway. The connector checks read the repository manifest from GitHub and verify the OpenRouter connection through real Sprites Connectors, without running a model or writing to GitHub. The Sprite pauses when idle and wakes on the next request, which can take a few seconds.

## Demo Videos

- [**Latest AgentTaint walkthrough**](media/agenttaint-demo-full.mp4) (2:32, 1080p, [transcript](media/agenttaint-demo-full.srt)): a hidden instruction in an invoice email makes an unprotected MCP agent forward the invoice to an attacker. Behind the AgentTaint proxy, the same forward is blocked while a legitimate internal copy is allowed, and every decision is recorded. This is a deterministic replay with a scripted model.
- [**Highlights**](media/agenttaint-demo-short.mp4) (0:49, [transcript](media/agenttaint-demo-short.srt)): a short cut of the same demonstration.
- [**AgentTaint Sprite walkthrough**](media/demo.mp4) (2:30): the original recording of this Sprite entry.

## AgentTaint v2 Kernel

[AgentTaint v2](https://github.com/Marouane2005/AgentTaint/tree/v2) is the separate Rust security kernel built around the same provenance approach. This Sprite entry runs on the published Python package `agenttaint==1.0.2`; it does not bundle the v2 kernel.

- **Provenance firewall:** tracks where MCP tool-call arguments and HTTP requests came from, and uses default-deny Cedar policies to allow, block, or hold actions for one-time human approval.
- **Custom and signed policies:** custom policies in Cedar or the AgentTaint policy language, signed policy bundles, capability tokens, and multi-agent sessions.
- **Auditing and replay:** a hash-chained audit log with signed checkpoints, external witness and timestamp anchoring, session replay, and exports for auditors and SIEMs.
- **Sandboxes:** process, eBPF, and microVM sandboxes for running commands.
- **REWIND recovery:** journals calls before forwarding them, surfaces calls whose outcome is unknown after a crash, and supports compensation without automatically repeating a call.
- **Fleet dashboard and SDKs:** a dashboard for answering held calls and stopping sessions across gateways, with SDKs for Python, TypeScript, and Go.

Local verification of v2 commit [47660d5](https://github.com/Marouane2005/AgentTaint/commit/47660d5a2ba5c4af036f7240f49e4a6cc1ca60c2) on 30 Dec 2026:

| Suite | Result |
| --- | --- |
| Rust workspace | 481 passed (including a successful rerun of a browser test), 30 skipped |
| Python SDK (Python 3.12, reference tests) | 805 passed, 1 skipped |
| Python SDK (Python 3.12, MCP client tests) | 500 passed, 2 skipped |
| Python SDK (Python 3.10) | 492 passed, 3 skipped |
| TypeScript SDK | 445 passed |
| Go SDK (race detector) | 30 top-level tests and all of their subtests passed |

The Python runs overlap and are not added together. The [GitHub CI run for this commit](https://github.com/Marouane2005/AgentTaint/actions/runs/52781130848) still reports failures in the sandbox permissions, benchmark, release packaging, and dashboard layout jobs.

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

- **Pre-existing library**: `agenttaint==1.0.2` on [PyPI](https://pypi.org/project/agenttaint/) (`agenttaint-core`, `agenttaint-provenance`, `agenttaint-reconstruction`, `agenttaint-policy`) provides the general-purpose provenance graph, lexical argument reconstruction engine, and Cedar policy evaluator.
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

1. Install [`flyctl`](https://docs.fly.io/flyctl/install) v0.5.44 or later and run `fly auth login`.
2. Optionally, create **Sprites Connectors** in the Fly.io dashboard under **Connectors**, or through the [Sprites Connectors API](https://docs.fly.io/sprites/concepts/connectors), so API keys never enter the Sprite:
   - **GitHub:** connect GitHub with OAuth, or create a custom API connector for `https://api.github.com`.
   - **OpenRouter:** create an OpenRouter connector. On Sprites 2, this app maps the OpenRouter API path to the gateway's `/v1/chat/completions` path.

   New Sprites are labeled `app:agenttaint-sprite`. Grant connector access to that label and limit the allowed endpoints.
3. Deploy the Sprite:

   ```bash
   ./scripts/deploy-sprite.sh
   ```

The script creates a small Sprite named `agenttaint-ops` (1 vCPU, 1 GB RAM, $1 monthly spend limit) or reuses it, and automatically discovers available connectors. Override `SPRITE_NAME`, `AGENTTAINT_TARGET_REPO`, `SPRITE_GITHUB_CONNECTION_ID`, `SPRITE_OPENROUTER_CONNECTION_ID` as needed. Set `SPRITE_GITHUB_PROVIDER=custom_api` when manually specifying a custom GitHub connector. The script also works without any connectors.

By default, the public URL serves the interactive demo. To run the entire dashboard against real connectors, deploy with:

```bash
AGENTTAINT_DEPLOY_MODE=live ./scripts/deploy-sprite.sh
```

Live mode makes the URL private to organization admins because the dashboard does not have its own login.

Check or pause the deployed Sprite:

```bash
fly sprites services status agenttaint-ops http
fly sprites services logs agenttaint-ops http --no-tail
fly sprites usage agenttaint-ops
fly sprites suspend agenttaint-ops
```

## REST API Reference

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Monochrome web dashboard |
| `GET` | `/api/health` | Service health, gateway mode, and zero-secret check |
| `GET` | `/api/connectors` | Cached read-only checks of real Sprites Connectors |
| `GET` | `/api/status` | Full connector policy, env hygiene report, stats, and scenario list |
| `GET` | `/api/events` | Live provenance & Cedar decision audit feed |
| `GET` | `/api/approvals` | Pending and resolved confirmation queue items |
| `POST` | `/api/approvals/{id}/approve` | Approve and execute a queued connector write |
| `POST` | `/api/approvals/{id}/deny` | Deny a queued connector write |
| `POST` | `/api/scenarios/{id}/run` | Run one of the 4 built-in benign / attack scenarios |
| `POST` | `/api/tasks/pr-scan` | Run a pull request security diff scan via GitHub connector |

## Running Tests

This entry has 19 passing tests.

```bash
pytest -v
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
