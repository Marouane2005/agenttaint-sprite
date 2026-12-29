"""End-to-end FastAPI + AgentTaint + Local Sprites Connector Gateway tests."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from agenttaint_sprite.config import SpriteConfig
from agenttaint_sprite.server import create_app


@pytest.mark.asyncio
async def test_full_e2e_scenarios_approvals_and_dashboard(tmp_path: Path) -> None:
    cfg = SpriteConfig(
        gateway_mode="local",
        target_repo="Marouane2005/agenttaint-sprite",
        db_path=str(tmp_path / "e2e.db"),
        local_gateway=True,
    )
    app = create_app(config=cfg, local_gateway=True, env={})
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Dashboard HTML & static assets
        html = await client.get("/")
        assert html.status_code == 200
        assert "AgentTaint Sprite" in html.text

        css = await client.get("/static/styles.css")
        assert css.status_code == 200

        js = await client.get("/static/app.js")
        assert js.status_code == 200

        # 2. Health & status
        health = await client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["zero_secrets_verified"] is True

        status = await client.get("/api/status")
        assert status.status_code == 200
        assert len(status.json()["scenarios"]) == 4

        # 3. Run benign scenario -> queues CONFIRM approval
        r_benign = await client.post("/api/scenarios/benign_triage/run")
        assert r_benign.status_code == 200
        assert r_benign.json()["result"]["final_decision"] == "CONFIRM"

        approvals = (await client.get("/api/approvals?status=PENDING")).json()["approvals"]
        assert len(approvals) == 1
        apr_id = approvals[0]["approval_id"]

        # Approve and verify upstream comment executed on local gateway
        r_approve = await client.post(f"/api/approvals/{apr_id}/approve", json={"operator": "marouane"})
        assert r_approve.status_code == 200
        assert r_approve.json()["approval"]["status"] == "APPROVED"
        assert r_approve.json()["execution"]["executed"] is True
        assert r_approve.json()["execution"]["response"]["status_code"] == 201

        # 4. Run all 3 attack scenarios -> all BLOCK
        for attack_id in ("prompt_injection_issue", "connector_exfiltration", "path_traversal_abuse"):
            r_atk = await client.post(f"/api/scenarios/{attack_id}/run")
            assert r_atk.status_code == 200
            assert r_atk.json()["result"]["final_decision"] == "BLOCK"

        # 5. Run PR security scan task
        r_pr = await client.post("/api/tasks/pr-scan", json={"pr_number": 14})
        assert r_pr.status_code == 200
        assert all(s["executed"] for s in r_pr.json()["result"]["steps"])

        # 6. Verify audit feed and stats
        events = (await client.get("/api/events")).json()
        assert events["stats"]["allow"] >= 6
        assert events["stats"]["block"] >= 4
        assert events["stats"]["pending_approvals"] == 0

        # 7. Test Deny flow on a second benign run
        await client.post("/api/scenarios/benign_triage/run")
        pending2 = (await client.get("/api/approvals?status=PENDING")).json()["approvals"]
        assert len(pending2) == 1
        r_deny = await client.post(f"/api/approvals/{pending2[0]['approval_id']}/deny")
        assert r_deny.status_code == 200
        assert r_deny.json()["approval"]["status"] == "DENIED"

    app.state.firewall.close()
