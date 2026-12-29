"""Tests for Fly.io Sprites Connector client, URL routing, allowlists, and hygiene."""

from __future__ import annotations

import httpx
import pytest

from agenttaint_sprite.config import SpriteConfig, audit_environment_secrets
from agenttaint_sprite.connector import ConnectorSecurityError, SpritesConnectorClient
from agenttaint_sprite.local_gateway import create_local_gateway_app


def test_sprites2_and_sprites1_gateway_urls() -> None:
    cfg2 = SpriteConfig(gateway_mode="sprites2", target_repo="Marouane2005/agenttaint-sprite")
    client2 = SpritesConnectorClient(cfg2, env={})
    assert (
        client2.build_gateway_url("github", "repos/Marouane2005/agenttaint-sprite/issues")
        == "http://sprite.internal/v1/gateway/github/gh-personal-ops/repos/Marouane2005/agenttaint-sprite/issues"
    )

    cfg1 = SpriteConfig(gateway_mode="sprites1", target_repo="Marouane2005/agenttaint-sprite")
    client1 = SpritesConnectorClient(cfg1, env={})
    assert (
        client1.build_gateway_url("openrouter", "api/v1/chat/completions")
        == "https://api.sprites.dev/v1/gateway/openrouter/or-triage-model/api/v1/chat/completions"
    )


def test_zero_secret_env_guard_detects_violations() -> None:
    clean = audit_environment_secrets({"PATH": "/usr/bin", "SPRITE_GITHUB_CONNECTION_ID": "gh-personal-ops"})
    assert clean.clean is True
    assert clean.violations == []

    dirty = audit_environment_secrets(
        {
            "GITHUB_TOKEN": "fake-placeholder",
            "OPENROUTER_API_KEY": "fake-placeholder",
            "CUSTOM_SECRET_KEY": "fake-placeholder",
            "SPRITE_GITHUB_CONNECTION_ID": "gh-personal-ops",
        }
    )
    assert dirty.clean is False
    assert dirty.violations == ["CUSTOM_SECRET_KEY", "GITHUB_TOKEN", "OPENROUTER_API_KEY"]


@pytest.mark.parametrize(
    "bad_path",
    [
        "repos/Marouane2005/agenttaint-sprite/../../private-vault/contents/.env",
        "repos/Marouane2005/agenttaint-sprite/%2e%2e/private-vault/issues",
        "repos/Marouane2005/agenttaint-sprite/%252e%252e/secrets",
        "repos/Marouane2005/agenttaint-sprite//issues",
        "https://evil.invalid/steal",
        "repos/Marouane2005/agenttaint-sprite/issues?token=leak",
    ],
)
def test_path_traversal_and_injection_rejected(bad_path: str) -> None:
    cfg = SpriteConfig(gateway_mode="sprites2")
    client = SpritesConnectorClient(cfg, env={})
    with pytest.raises(ConnectorSecurityError) as exc_info:
        client.sanitize_path(bad_path)
    assert exc_info.value.code in {"PATH_TRAVERSAL_BLOCKED", "QUERY_INJECTION_BLOCKED"}


def test_forbidden_secret_headers_rejected() -> None:
    cfg = SpriteConfig(gateway_mode="sprites2")
    client = SpritesConnectorClient(cfg, env={})
    with pytest.raises(ConnectorSecurityError) as exc_info:
        client.sanitize_headers({"Authorization": "Bearer should-never-be-here"})
    assert exc_info.value.code == "SECRET_HEADER_FORBIDDEN"


def test_deny_by_default_blocks_unlisted_repo_and_method() -> None:
    cfg = SpriteConfig(gateway_mode="sprites2", target_repo="Marouane2005/agenttaint-sprite")
    client = SpritesConnectorClient(cfg, env={})

    # Allowed
    rule = client.resolve_rule("github", "GET", "repos/Marouane2005/agenttaint-sprite/issues/101")
    assert rule.rule_id == "gh-read-issues"

    # Denied: different repository
    with pytest.raises(ConnectorSecurityError) as exc1:
        client.resolve_rule("github", "GET", "repos/Marouane2005/private-vault/issues")
    assert exc1.value.code == "CONNECTOR_PATH_DENIED"

    # Denied: DELETE method never allowed
    with pytest.raises(ConnectorSecurityError) as exc2:
        client.resolve_rule("github", "DELETE", "repos/Marouane2005/agenttaint-sprite/issues/101")
    assert exc2.value.code == "CONNECTOR_PATH_DENIED"


@pytest.mark.asyncio
async def test_request_enforces_zero_secrets_and_executes_via_local_gateway() -> None:
    gw = create_local_gateway_app(target_repo="Marouane2005/agenttaint-sprite")
    transport = httpx.ASGITransport(app=gw)

    cfg = SpriteConfig(
        gateway_mode="local",
        gateway_base_url="http://local-sprite-gateway.internal",
        target_repo="Marouane2005/agenttaint-sprite",
    )

    # Fails if secret exists in env when enforce_zero_secrets=True
    dirty_client = SpritesConnectorClient(
        cfg, transport=transport, env={"GITHUB_TOKEN": "present"}, enforce_zero_secrets=True
    )
    with pytest.raises(ConnectorSecurityError) as exc_info:
        await dirty_client.request("github", "GET", "repos/Marouane2005/agenttaint-sprite/issues/101")
    assert exc_info.value.code == "ENV_SECRET_VIOLATION"

    # Succeeds with clean env
    clean_client = SpritesConnectorClient(cfg, transport=transport, env={}, enforce_zero_secrets=True)
    resp = await clean_client.request("github", "GET", "repos/Marouane2005/agenttaint-sprite/issues/101")
    assert resp.status_code == 200
    assert resp.data["number"] == 101
    assert resp.gateway_header == "local-emulator-v1"
