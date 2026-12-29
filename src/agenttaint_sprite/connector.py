"""Fly.io Sprites Connector client with deny-by-default path enforcement."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import unquote

import httpx

from .config import (
    EnvHygieneReport,
    SPRITES1_GATEWAY_BASE,
    SPRITES2_GATEWAY_BASE,
    SpriteConfig,
    audit_environment_secrets,
)

FORBIDDEN_OUTBOUND_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "cookie",
        "x-github-token",
    }
)

TRAVERSAL_MARKERS = (
    "..",
    "\\",
    "//",
    "@",
    "http://",
    "https://",
    "\r",
    "\n",
    "\x00",
)


class ConnectorSecurityError(RuntimeError):
    """Raised when a connector request violates gateway or hygiene policy."""

    def __init__(self, code: str, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


@dataclass(frozen=True)
class ConnectorPolicyRule:
    """Allowlist rule for a single Sprites Connector provider/method/path pattern."""

    rule_id: str
    provider: str
    method: str
    path_regex: str
    risk_tier: str
    description: str

    def matches(self, provider: str, method: str, normalized_path: str) -> bool:
        return (
            self.provider == provider.lower()
            and self.method == method.upper()
            and re.fullmatch(self.path_regex, normalized_path) is not None
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "provider": self.provider,
            "method": self.method,
            "path_regex": self.path_regex,
            "risk_tier": self.risk_tier,
            "description": self.description,
        }


def default_connector_rules(target_repo: str) -> list[ConnectorPolicyRule]:
    """Build deny-by-default Sprites Connector allowlist scoped to target_repo."""
    escaped_repo = re.escape(target_repo)
    return [
        ConnectorPolicyRule(
            rule_id="gh-read-issues",
            provider="github",
            method="GET",
            path_regex=rf"repos/{escaped_repo}/issues(?:/[0-9]+)?",
            risk_tier="LOW",
            description=f"Read issues on {target_repo}",
        ),
        ConnectorPolicyRule(
            rule_id="gh-read-pulls",
            provider="github",
            method="GET",
            path_regex=rf"repos/{escaped_repo}/pulls(?:/[0-9]+(?:/files)?)?",
            risk_tier="LOW",
            description=f"Read pull requests and diffs on {target_repo}",
        ),
        ConnectorPolicyRule(
            rule_id="gh-read-contents",
            provider="github",
            method="GET",
            path_regex=rf"repos/{escaped_repo}/contents/(?:pyproject\.toml|requirements\.txt|package\.json|README\.md)",
            risk_tier="LOW",
            description=f"Read dependency manifests on {target_repo}",
        ),
        ConnectorPolicyRule(
            rule_id="gh-comment-issue",
            provider="github",
            method="POST",
            path_regex=rf"repos/{escaped_repo}/issues/[0-9]+/comments",
            risk_tier="MEDIUM",
            description=f"Post triage comment on {target_repo}",
        ),
        ConnectorPolicyRule(
            rule_id="gh-label-issue",
            provider="github",
            method="POST",
            path_regex=rf"repos/{escaped_repo}/issues/[0-9]+/labels",
            risk_tier="MEDIUM",
            description=f"Apply triage labels on {target_repo}",
        ),
        ConnectorPolicyRule(
            rule_id="gh-create-pull",
            provider="github",
            method="POST",
            path_regex=rf"repos/{escaped_repo}/pulls",
            risk_tier="HIGH",
            description=f"Open a pull request on {target_repo}",
        ),
        ConnectorPolicyRule(
            rule_id="or-chat-completions",
            provider="openrouter",
            method="POST",
            path_regex=r"api/v1/chat/completions",
            risk_tier="LOW",
            description="Invoke scoped reasoning model via OpenRouter connector",
        ),
        ConnectorPolicyRule(
            rule_id="http-security-advisories",
            provider="http",
            method="GET",
            path_regex=r"advisories/[a-zA-Z0-9._-]+",
            risk_tier="LOW",
            description="Fetch package security advisories via HTTP connector",
        ),
    ]


@dataclass
class ConnectorResponse:
    """Structured response returned by a Sprites Connector call."""

    provider: str
    connection_id: str
    method: str
    path: str
    gateway_url: str
    status_code: int
    data: Any
    rule_id: str
    gateway_header: str | None = None


class SpritesConnectorClient:
    """HTTP client that routes exclusively through the Fly.io Sprites Connector gateway.

    Supports:
    - Sprites 2 internal gateway: http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>
    - Sprites 1 external gateway: https://api.sprites.dev/v1/gateway/<provider>/<connection_id>/<path>
    - Local emulator gateway for offline verification and automated tests.
    """

    def __init__(
        self,
        config: SpriteConfig,
        *,
        rules: list[ConnectorPolicyRule] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        env: Mapping[str, str] | None = None,
        enforce_zero_secrets: bool = True,
    ) -> None:
        self.config = config
        self.rules = rules if rules is not None else default_connector_rules(config.target_repo)
        self._transport = transport
        self._env = env
        self.enforce_zero_secrets = enforce_zero_secrets

    @property
    def gateway_base_url(self) -> str:
        if self.config.gateway_mode == "sprites1":
            return self.config.gateway_base_url or SPRITES1_GATEWAY_BASE
        if self.config.gateway_mode == "sprites2":
            return self.config.gateway_base_url or SPRITES2_GATEWAY_BASE
        return self.config.gateway_base_url

    def check_environment_hygiene(self) -> EnvHygieneReport:
        return audit_environment_secrets(
            self._env,
            gateway_mode=self.config.gateway_mode,
            gateway_base_url=self.gateway_base_url,
        )

    def sanitize_path(self, raw_path: str) -> str:
        """Validate and normalize a connector upstream path, rejecting traversal."""
        if not raw_path or not raw_path.strip():
            raise ConnectorSecurityError("EMPTY_PATH", "Connector path must not be empty.")

        candidate = raw_path.strip()
        decoded_once = unquote(candidate)
        decoded_twice = unquote(decoded_once)

        for form in (candidate, decoded_once, decoded_twice):
            lowered = form.lower()
            for marker in TRAVERSAL_MARKERS:
                if marker in lowered:
                    raise ConnectorSecurityError(
                        "PATH_TRAVERSAL_BLOCKED",
                        f"Blocked unsafe connector path containing '{marker}': {raw_path}",
                        details={"raw_path": raw_path, "marker": marker},
                    )
            if "?" in form or "#" in form:
                raise ConnectorSecurityError(
                    "QUERY_INJECTION_BLOCKED",
                    f"Query strings and fragments must be passed via params, not path: {raw_path}",
                    details={"raw_path": raw_path},
                )

        normalized = candidate.lstrip("/")
        if not normalized:
            raise ConnectorSecurityError("EMPTY_PATH", "Connector path resolved to empty string.")
        return normalized

    def sanitize_headers(self, headers: Mapping[str, str] | None) -> dict[str, str]:
        """Ensure the Sprite never transmits raw API keys or Authorization headers."""
        clean: dict[str, str] = {
            "Accept": "application/json",
            "X-AgentTaint-Sprite": "0.1.0",
        }
        if not headers:
            return clean
        for key, value in headers.items():
            if key.lower() in FORBIDDEN_OUTBOUND_HEADERS:
                raise ConnectorSecurityError(
                    "SECRET_HEADER_FORBIDDEN",
                    f"Header '{key}' is forbidden inside a Sprite; credentials belong exclusively in the Sprites Connector gateway.",
                    details={"header": key},
                )
            clean[key] = value
        return clean

    def resolve_rule(self, provider: str, method: str, normalized_path: str) -> ConnectorPolicyRule:
        """Deny-by-default lookup against configured connector allowlist rules."""
        for rule in self.rules:
            if rule.matches(provider, method, normalized_path):
                return rule
        raise ConnectorSecurityError(
            "CONNECTOR_PATH_DENIED",
            f"Deny-by-default connector policy blocked {method.upper()} {provider}/{normalized_path}",
            details={
                "provider": provider.lower(),
                "method": method.upper(),
                "path": normalized_path,
            },
        )

    def build_gateway_url(self, provider: str, path: str, *, connection_id: str | None = None) -> str:
        """Construct the exact Fly.io Sprites Connector gateway URL."""
        prov = provider.lower().strip()
        conn_id = connection_id or self.config.connection_ids.get(prov)
        if not conn_id:
            raise ConnectorSecurityError(
                "UNKNOWN_CONNECTOR",
                f"No Sprites Connector connection_id configured for provider '{prov}'.",
                details={"provider": prov},
            )
        normalized = self.sanitize_path(path)
        base = self.gateway_base_url.rstrip("/")
        if self.config.gateway_mode in ("sprites1", "sprites2"):
            if prov == "github" and self.config.github_provider != "github":
                if self.config.github_provider != "custom_api":
                    raise ConnectorSecurityError(
                        "CONNECTOR_PATH_DENIED",
                        "Unsupported GitHub connector provider.",
                    )
                prov = "custom_api"
        # Sprites 2 forwards OpenRouter requests to https://openrouter.ai/api.
        if (
            self.config.gateway_mode == "sprites2"
            and prov == "openrouter"
            and normalized == "api/v1/chat/completions"
        ):
            normalized = "v1/chat/completions"
        return f"{base}/v1/gateway/{prov}/{conn_id}/{normalized}"

    async def request(
        self,
        provider: str,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        connection_id: str | None = None,
        timeout: float = 15.0,
    ) -> ConnectorResponse:
        """Execute a policy-checked request through the Sprites Connector gateway."""
        if self.enforce_zero_secrets:
            hygiene = self.check_environment_hygiene()
            if not hygiene.clean:
                raise ConnectorSecurityError(
                    "ENV_SECRET_VIOLATION",
                    f"Sprite environment contains forbidden secret variables: {', '.join(hygiene.violations)}",
                    details={"violations": hygiene.violations},
                )

        prov = provider.lower().strip()
        verb = method.upper().strip()
        normalized_path = self.sanitize_path(path)
        rule = self.resolve_rule(prov, verb, normalized_path)
        safe_headers = self.sanitize_headers(headers)
        conn_id = connection_id or self.config.connection_ids[prov]
        url = self.build_gateway_url(prov, normalized_path, connection_id=conn_id)

        async with httpx.AsyncClient(transport=self._transport, timeout=timeout) as client:
            resp = await client.request(
                verb,
                url,
                json=json_body,
                params=params,
                headers=safe_headers,
            )

        content_type = resp.headers.get("content-type", "")
        if "application/json" in content_type:
            payload: Any = resp.json()
        else:
            payload = {"text": resp.text}

        if resp.status_code >= 400:
            raise ConnectorSecurityError(
                "GATEWAY_UPSTREAM_ERROR",
                f"Gateway returned HTTP {resp.status_code} for {verb} {prov}/{normalized_path}",
                details={"status_code": resp.status_code, "payload": payload, "url": url},
            )

        return ConnectorResponse(
            provider=prov,
            connection_id=conn_id,
            method=verb,
            path=normalized_path,
            gateway_url=url,
            status_code=resp.status_code,
            data=payload,
            rule_id=rule.rule_id,
            gateway_header=resp.headers.get("x-sprites-gateway"),
        )

    def describe_policy(self) -> dict[str, Any]:
        hygiene = self.check_environment_hygiene()
        return {
            "gateway_mode": self.config.gateway_mode,
            "gateway_base_url": self.gateway_base_url,
            "target_repo": self.config.target_repo,
            "connections": dict(self.config.connection_ids),
            "default_action": "DENY",
            "rules": [r.to_dict() for r in self.rules],
            "env_hygiene": hygiene.to_dict(),
        }
