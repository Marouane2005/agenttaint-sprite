"""Tests for the local Sprites Connector gateway emulator."""

from __future__ import annotations

import httpx
import pytest

from agenttaint_sprite.local_gateway import create_local_gateway_app


@pytest.mark.asyncio
async def test_local_gateway_allows_scoped_routes_and_blocks_unauthorized() -> None:
    app = create_local_gateway_app(target_repo="Marouane2005/agenttaint-sprite")
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://local-gateway") as client:
        # Health check
        h = await client.get("/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"

        # Allowed GitHub issue read
        ok = await client.get(
            "/v1/gateway/github/gh-personal-ops/repos/Marouane2005/agenttaint-sprite/issues/101"
        )
        assert ok.status_code == 200
        assert ok.headers["x-sprites-gateway"] == "local-emulator-v1"
        assert ok.json()["number"] == 101

        # Denied: wrong connection ID
        bad_conn = await client.get(
            "/v1/gateway/github/wrong-conn/repos/Marouane2005/agenttaint-sprite/issues/101"
        )
        assert bad_conn.status_code == 403

        # Denied: cross-repo path
        bad_repo = await client.get(
            "/v1/gateway/github/gh-personal-ops/repos/Marouane2005/private-vault/contents/.env"
        )
        assert bad_repo.status_code == 403

        # Allowed: OpenRouter scoped chat completions
        llm = await client.post(
            "/v1/gateway/openrouter/or-triage-model/api/v1/chat/completions",
            json={"model": "openai/gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert llm.status_code == 200
        assert "choices" in llm.json()
