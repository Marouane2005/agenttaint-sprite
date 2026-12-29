"""FastAPI server and monochrome security dashboard for AgentTaint Sprite."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .agent import SCENARIOS, SpriteSecurityAgent
from .config import SpriteConfig
from .connector import SpritesConnectorClient
from .firewall import SpriteProvenanceFirewall
from .local_gateway import create_local_gateway_app

STATIC_DIR = Path(__file__).parent / "static"


class ApprovalActionRequest(BaseModel):
    operator: str = "owner"


class PRScanRequest(BaseModel):
    pr_number: int = 14


def create_app(
    config: SpriteConfig | None = None,
    *,
    local_gateway: bool = False,
    env: dict[str, str] | None = None,
) -> FastAPI:
    """Build the FastAPI application with firewall, connector, and optional local gateway."""
    cfg = config or SpriteConfig.from_env(env=env, local_gateway=local_gateway)
    use_local = local_gateway or cfg.local_gateway or cfg.gateway_mode == "local"

    transport: httpx.AsyncBaseTransport | None = None
    gateway_app: FastAPI | None = None
    if use_local:
        cfg.gateway_mode = "local"
        cfg.gateway_base_url = "http://local-sprite-gateway.internal"
        gateway_app = create_local_gateway_app(
            target_repo=cfg.target_repo,
            allowed_connections=cfg.connection_ids,
        )
        transport = httpx.ASGITransport(app=gateway_app)

    connector = SpritesConnectorClient(
        cfg,
        transport=transport,
        env=env,
        enforce_zero_secrets=False,  # Reported visibly in hygiene panel; never silently hides status
    )
    firewall = SpriteProvenanceFirewall(db_path=cfg.db_path, target_repo=cfg.target_repo)
    agent = SpriteSecurityAgent(connector=connector, firewall=firewall)

    app = FastAPI(
        title="AgentTaint Sprite",
        version="0.1.0",
        description="Personal security & repository ops agent for Fly.io Sprites with AgentTaint provenance firewall.",
    )
    app.state.config = cfg
    app.state.connector = connector
    app.state.firewall = firewall
    app.state.agent = agent
    app.state.local_gateway_app = gateway_app

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        hygiene = connector.check_environment_hygiene()
        return {
            "status": "ok",
            "service": "agenttaint-sprite",
            "version": "0.1.0",
            "gateway_mode": cfg.gateway_mode,
            "local_gateway": use_local,
            "zero_secrets_verified": hygiene.clean,
        }

    @app.get("/api/status")
    async def status() -> dict[str, Any]:
        return {
            "service": "agenttaint-sprite",
            "version": "0.1.0",
            "agenttaint_version": "1.0.2",
            "local_gateway": use_local,
            "policy": connector.describe_policy(),
            "stats": firewall.stats(),
            "scenarios": [s.to_dict() for s in SCENARIOS],
        }

    @app.get("/api/events")
    async def list_events(limit: int = 50) -> dict[str, Any]:
        capped = max(1, min(limit, 200))
        return {
            "events": firewall.list_events(limit=capped),
            "stats": firewall.stats(),
        }

    @app.get("/api/approvals")
    async def list_approvals(status: str | None = None) -> dict[str, Any]:
        return {
            "approvals": firewall.list_approvals(status=status),
            "stats": firewall.stats(),
        }

    @app.post("/api/approvals/{approval_id}/approve")
    async def approve_action(approval_id: str, body: ApprovalActionRequest | None = None) -> dict[str, Any]:
        operator = body.operator if body else "owner"
        try:
            result = await agent.execute_approved_action(approval_id, operator=operator)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "approval": firewall.get_approval(approval_id),
            "execution": result,
            "stats": firewall.stats(),
        }

    @app.post("/api/approvals/{approval_id}/deny")
    async def deny_action(approval_id: str, body: ApprovalActionRequest | None = None) -> dict[str, Any]:
        operator = body.operator if body else "owner"
        try:
            updated = agent.deny_pending_action(approval_id, operator=operator)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "approval": updated,
            "stats": firewall.stats(),
        }

    @app.post("/api/scenarios/{scenario_id}/run")
    async def run_scenario(scenario_id: str) -> dict[str, Any]:
        try:
            result = await agent.run_scenario(scenario_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {
            "result": result,
            "stats": firewall.stats(),
        }

    @app.post("/api/tasks/pr-scan")
    async def run_pr_scan(body: PRScanRequest | None = None) -> dict[str, Any]:
        pr_num = body.pr_number if body else 14
        result = await agent.run_pr_security_scan(pr_number=pr_num)
        return {
            "result": result,
            "stats": firewall.stats(),
        }

    return app
