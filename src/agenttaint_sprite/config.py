"""Configuration and zero-secret environment hygiene verification."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Mapping

SPRITES2_GATEWAY_BASE = "http://sprite.internal"
SPRITES1_GATEWAY_BASE = "https://api.sprites.dev"

FORBIDDEN_ENV_EXACT = frozenset(
    {
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "OPENROUTER_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "FLY_API_TOKEN",
        "STRIPE_SECRET_KEY",
        "SLACK_BOT_TOKEN",
        "DATABASE_PASSWORD",
    }
)

FORBIDDEN_ENV_PATTERNS = (
    re.compile(r".*_API_KEY$", re.IGNORECASE),
    re.compile(r".*_SECRET(_KEY)?$", re.IGNORECASE),
    re.compile(r".*_ACCESS_TOKEN$", re.IGNORECASE),
    re.compile(r".*_PRIVATE_KEY$", re.IGNORECASE),
)

# Variables that look token-like by suffix but are harmless non-secret identifiers
ALLOWED_NON_SECRET_VARS = frozenset(
    {
        "SPRITE_GITHUB_CONNECTION_ID",
        "SPRITE_OPENROUTER_CONNECTION_ID",
        "SPRITE_HTTP_CONNECTION_ID",
    }
)


@dataclass(frozen=True)
class EnvHygieneReport:
    """Result of verifying that no upstream API secrets reside in the Sprite env."""

    clean: bool
    violations: list[str]
    checked_count: int
    gateway_mode: str
    gateway_base_url: str

    def to_dict(self) -> dict[str, object]:
        return {
            "clean": self.clean,
            "violations": list(self.violations),
            "violation_count": len(self.violations),
            "checked_count": self.checked_count,
            "gateway_mode": self.gateway_mode,
            "gateway_base_url": self.gateway_base_url,
            "zero_secrets_verified": self.clean,
        }


def audit_environment_secrets(
    env: Mapping[str, str] | None = None,
    *,
    gateway_mode: str = "sprites2",
    gateway_base_url: str = SPRITES2_GATEWAY_BASE,
) -> EnvHygieneReport:
    """Scan environment variable names for forbidden upstream API credentials.

    Never reads or exposes secret values; reports only offending variable names.
    """
    source = os.environ if env is None else env
    violations: list[str] = []
    for key, value in source.items():
        if not value or key in ALLOWED_NON_SECRET_VARS:
            continue
        if key in FORBIDDEN_ENV_EXACT or any(p.match(key) for p in FORBIDDEN_ENV_PATTERNS):
            violations.append(key)
    violations.sort()
    return EnvHygieneReport(
        clean=len(violations) == 0,
        violations=violations,
        checked_count=len(source),
        gateway_mode=gateway_mode,
        gateway_base_url=gateway_base_url,
    )


@dataclass
class SpriteConfig:
    """Runtime settings for AgentTaint Sprite."""

    gateway_mode: str = "sprites2"
    gateway_base_url: str = SPRITES2_GATEWAY_BASE
    github_connection_id: str = "gh-personal-ops"
    openrouter_connection_id: str = "or-triage-model"
    http_connection_id: str = "http-docs-fetch"
    target_repo: str = "Marouane2005/agenttaint-sprite"
    db_path: str = "/tmp/agenttaint-sprite.db"
    host: str = "0.0.0.0"
    port: int = 8080
    local_gateway: bool = False
    connection_ids: dict[str, str] = field(default_factory=dict)
    github_provider: str = "github"

    def __post_init__(self) -> None:
        if not self.connection_ids:
            self.connection_ids = {
                "github": self.github_connection_id,
                "openrouter": self.openrouter_connection_id,
                "http": self.http_connection_id,
            }
        if self.gateway_mode == "sprites1" and self.gateway_base_url == SPRITES2_GATEWAY_BASE:
            self.gateway_base_url = SPRITES1_GATEWAY_BASE

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, *, local_gateway: bool = False) -> "SpriteConfig":
        source = os.environ if env is None else env
        mode = "local" if local_gateway else source.get("SPRITE_GATEWAY_MODE", "sprites2").strip().lower()
        default_base = (
            SPRITES1_GATEWAY_BASE if mode == "sprites1" else SPRITES2_GATEWAY_BASE
        )
        base_url = source.get("SPRITE_GATEWAY_BASE_URL", default_base).strip().rstrip("/")
        return cls(
            gateway_mode=mode,
            gateway_base_url=base_url,
            github_connection_id=source.get("SPRITE_GITHUB_CONNECTION_ID", "gh-personal-ops").strip(),
            openrouter_connection_id=source.get("SPRITE_OPENROUTER_CONNECTION_ID", "or-triage-model").strip(),
            http_connection_id=source.get("SPRITE_HTTP_CONNECTION_ID", "http-docs-fetch").strip(),
            target_repo=source.get("AGENTTAINT_TARGET_REPO", "Marouane2005/agenttaint-sprite").strip(),
            db_path=source.get("AGENTTAINT_DB_PATH", "/tmp/agenttaint-sprite.db").strip(),
            host=source.get("AGENTTAINT_HOST", "0.0.0.0").strip(),
            port=int(source.get("AGENTTAINT_PORT", "8080")),
            local_gateway=local_gateway,
            github_provider=source.get("SPRITE_GITHUB_PROVIDER", "github").strip().lower(),
        )
