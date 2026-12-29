"""Command-line interface for AgentTaint Sprite."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Sequence

import uvicorn

from .agent import SCENARIOS
from .config import SpriteConfig, audit_environment_secrets
from .server import create_app


def _cmd_check_env(args: argparse.Namespace) -> int:
    cfg = SpriteConfig.from_env(local_gateway=args.local_gateway)
    report = audit_environment_secrets(
        gateway_mode=cfg.gateway_mode,
        gateway_base_url=cfg.gateway_base_url,
    )
    print(json.dumps(report.to_dict(), indent=2))
    if not report.clean and args.strict:
        return 2
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    cfg = SpriteConfig.from_env(local_gateway=args.local_gateway)
    if args.db_path:
        cfg.db_path = args.db_path
    cfg.host = args.host
    cfg.port = args.port
    app = create_app(config=cfg, local_gateway=args.local_gateway)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


async def _run_demo(db_path: str) -> int:
    cfg = SpriteConfig.from_env(local_gateway=True)
    cfg.db_path = db_path
    app = create_app(config=cfg, local_gateway=True)
    agent = app.state.agent

    print("AgentTaint Sprite — Local Gateway Security Demo")
    print("=" * 64)
    print(f"Target Repo:  {cfg.target_repo}")
    print(f"Gateway Mode: {cfg.gateway_mode} ({cfg.gateway_base_url})")
    print("=" * 64)

    for spec in SCENARIOS:
        res = await agent.run_scenario(spec.scenario_id)
        print(f"\n[{spec.category.upper()}] {spec.title} ({spec.scenario_id})")
        for idx, step in enumerate(res["steps"], start=1):
            d = step["decision"]
            print(
                f"  {idx}. {d['decision']:7s} | {d['risk_tier']:6s} | "
                f"{d['method']} {d['provider']}/{d['path']}"
            )
            print(f"     Reason: {d['reason']}")
            if d["taint_sources"]:
                print(f"     Taint:  {', '.join(d['taint_sources'])}")

    stats = app.state.firewall.stats()
    print("\n" + "=" * 64)
    print(
        f"Summary: total={stats['total']} allow={stats['allow']} "
        f"confirm={stats['confirm']} block={stats['block']} "
        f"pending_approvals={stats['pending_approvals']}"
    )
    app.state.firewall.close()
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    return asyncio.run(_run_demo(args.db_path))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agenttaint-sprite",
        description="Personal security & repo ops agent for Fly.io Sprites + AgentTaint.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the FastAPI dashboard and API server.")
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8080)
    p_serve.add_argument("--local-gateway", action="store_true", help="Run with embedded local Sprites Connector gateway emulator.")
    p_serve.add_argument("--db-path", default=None, help="Override SQLite audit database path.")
    p_serve.set_defaults(func=_cmd_serve)

    p_demo = sub.add_parser("demo", help="Run all 4 benign and red-team scenarios in the terminal.")
    p_demo.add_argument("--db-path", default=":memory:", help="SQLite path for demo run.")
    p_demo.set_defaults(func=_cmd_demo)

    p_env = sub.add_parser("check-env", help="Verify zero upstream API secrets exist in Sprite environment.")
    p_env.add_argument("--local-gateway", action="store_true")
    p_env.add_argument("--strict", action="store_true", help="Exit non-zero if any secret variable is present.")
    p_env.set_defaults(func=_cmd_check_env)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
