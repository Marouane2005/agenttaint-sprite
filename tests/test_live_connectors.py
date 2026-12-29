from pathlib import Path

import httpx
import pytest

from agenttaint_sprite.config import SpriteConfig
from agenttaint_sprite.connector import ConnectorResponse, ConnectorSecurityError, SpritesConnectorClient
from agenttaint_sprite.server import create_app


def test_sprites2_connector_url_translation() -> None:
    cfg = SpriteConfig(gateway_mode="sprites2", github_provider="custom_api")
    client = SpritesConnectorClient(cfg, env={})
    assert client.build_gateway_url("openrouter", "api/v1/chat/completions") == (
        "http://sprite.internal/v1/gateway/openrouter/or-triage-model/v1/chat/completions"
    )
    assert client.build_gateway_url("github", "repos/a/b/issues") == (
        "http://sprite.internal/v1/gateway/custom_api/gh-personal-ops/repos/a/b/issues"
    )
    local = SpritesConnectorClient(
        SpriteConfig(gateway_mode="local", github_provider="custom_api"), env={}
    )
    assert "/v1/gateway/github/" in local.build_gateway_url("github", "repos/a/b/issues")
    assert local.build_gateway_url("openrouter", "api/v1/chat/completions").endswith(
        "/api/v1/chat/completions"
    )


@pytest.mark.asyncio
async def test_live_connector_checks_are_read_only_and_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []

    async def fake_request(self, provider, method, path, **kwargs):
        normalized = self.sanitize_path(path)
        self.resolve_rule(provider, method, normalized)
        calls.append((provider, method, path))
        if provider == "github":
            return ConnectorResponse(provider, "gh", method, path, "", 200, {"content": "private"}, "r", None)
        raise ConnectorSecurityError(
            "GATEWAY_UPSTREAM_ERROR", "failed", details={"status_code": 403, "payload": "private"}
        )

    monkeypatch.setattr(SpritesConnectorClient, "request", fake_request)
    cfg = SpriteConfig(gateway_mode="local", db_path=str(tmp_path / "live.db"), local_gateway=True)
    app = create_app(
        config=cfg,
        local_gateway=True,
        env={
            "AGENTTAINT_LIVE_GITHUB_CONNECTION_ID": "gh",
            "AGENTTAINT_LIVE_OPENROUTER_CONNECTION_ID": "or",
        },
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        first = await client.get("/api/connectors")
        second = await client.get("/api/connectors")
    app.state.firewall.close()
    assert first.status_code == 200
    assert first.json() == second.json()
    data = first.json()["connectors"]
    assert data["github"]["ok"] is True
    assert data["openrouter"] == {"configured": True, "ok": False, "http_status": 403}
    assert "private" not in first.text
    assert len(calls) == 2
    assert all(method == "GET" for _, method, _ in calls)
