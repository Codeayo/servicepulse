"""Automated pytest suite for ServicePulse."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.alerts import AlertDispatcher, SIGNATURE_HEADER, TIMESTAMP_HEADER, sign_payload, verify_signature
from app.config import Settings
from app.db import Database
from app.main import create_app
from app.models import EndpointIn
from app.probe import evaluate_assertions, run_probe
from app.repository import Repository, percentile
from app.security import BlockedTargetError, validate_target_syntax


def test_ssrf_blocks_private_and_loopback_when_disabled() -> None:
    for bad in (
        "http://127.0.0.1:8000/health",
        "http://localhost:3000/status",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
    ):
        with pytest.raises(BlockedTargetError):
            validate_target_syntax(bad, allow_private=False)

    validate_target_syntax("https://api.github.com/zen", allow_private=False)
    validate_target_syntax("http://127.0.0.1:8000/health", allow_private=True)


def test_json_assertions_and_percentile() -> None:
    doc = {"status": {"indicator": "ok"}, "items": [{"id": 42, "tags": ["prod", "us"]}]}
    assert evaluate_assertions(doc, [{"path": "status.indicator", "op": "equals", "value": "ok"}]) == []
    assert evaluate_assertions(doc, [{"path": "items.0.tags", "op": "contains", "value": "prod"}]) == []
    fails = evaluate_assertions(doc, [{"path": "status.indicator", "op": "equals", "value": "down"}])
    assert len(fails) == 1

    assert percentile([10.0, 20.0, 30.0, 40.0, 100.0], 95) == 100.0
    assert percentile([], 50) is None


def test_hmac_signature_and_replay_protection() -> None:
    secret = "super-secret"
    body = b'{"event":"incident.opened"}'
    now = 1_700_000_000.0
    sig = sign_payload(secret, str(int(now)), body)
    assert verify_signature(secret, str(int(now)), body, sig, now=now + 10)
    assert not verify_signature(secret, str(int(now - 600)), body, sig, now=now)  # stale replay
    assert not verify_signature("wrong-secret", str(int(now)), body, sig, now=now)


def test_alert_retry_backoff_succeeds_on_third_attempt(tmp_path: Path) -> None:
    db = Database(str(tmp_path / "alerts.db"))
    repo = Repository(db)
    ep = repo.create_endpoint(EndpointIn(name="Billing", url="https://example.com/health"))
    inc = repo.create_incident(ep["id"], "critical", "status 503", "2026-01-01T00:00:00+00:00", "status_mismatch")

    calls = {"n": 0}
    captured_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(502, text="bad gateway")
        captured_headers.update(dict(request.headers))
        return httpx.Response(200, text="ok")

    async def run() -> dict:
        async def no_sleep(_: float) -> None:
            return None

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            dispatcher = AlertDispatcher(
                repo, client, url="https://hooks.example.com/test", secret="s3cr3t", max_attempts=4, sleep=no_sleep
            )
            return await dispatcher.send("opened", inc, ep)

    res = asyncio.run(run())
    assert res["status"] == "delivered"
    assert res["attempts"] == 3
    assert SIGNATURE_HEADER.lower() in captured_headers
    assert TIMESTAMP_HEADER.lower() in captured_headers
    db.close()


def test_incident_lifecycle_and_api_end_to_end(tmp_path: Path) -> None:
    mode = {"state": "ok"}

    def mock_target(request: httpx.Request) -> httpx.Response:
        if mode["state"] == "fail":
            return httpx.Response(503, json={"status": "down"})
        return httpx.Response(200, json={"status": "ok"})

    settings = Settings(
        db_path=str(tmp_path / "sp.db"),
        scheduler_enabled=False,
        allow_private_targets=True,
    )
    app = create_app(settings=settings, transport=httpx.MockTransport(mock_target))

    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200

        # SSRF check via API when allow_private=False is tested separately; here create mock endpoint
        create_resp = client.post(
            "/api/endpoints",
            json={
                "name": "Orders API",
                "url": "https://orders.example.com/health",
                "expected_status": 200,
                "max_latency_ms": 1000,
                "failure_threshold": 2,
                "recovery_threshold": 2,
                "assertions": [{"path": "status", "op": "equals", "value": "ok"}],
            },
        )
        assert create_resp.status_code == 201
        ep_id = create_resp.json()["endpoint"]["id"]

        # 1st failure does not open incident yet (flapping protection)
        mode["state"] = "fail"
        p1 = client.post(f"/api/endpoints/{ep_id}/probe").json()["probe"]
        assert not p1["ok"]
        assert p1["transition"] is None

        # 2nd consecutive failure opens incident
        p2 = client.post(f"/api/endpoints/{ep_id}/probe").json()["probe"]
        assert p2["transition"]["action"] == "opened"
        inc_id = p2["transition"]["incident_id"]

        # Acknowledge incident
        ack = client.post(f"/api/incidents/{inc_id}/acknowledge")
        assert ack.status_code == 200
        assert ack.json()["incident"]["status"] == "acknowledged"

        # 2 consecutive successes auto-resolve incident
        mode["state"] = "ok"
        r1 = client.post(f"/api/endpoints/{ep_id}/probe").json()["probe"]
        assert r1["transition"] is None
        r2 = client.post(f"/api/endpoints/{ep_id}/probe").json()["probe"]
        assert r2["transition"]["action"] == "resolved"

        inc_detail = client.get(f"/api/incidents/{inc_id}").json()["incident"]
        assert inc_detail["status"] == "resolved"
        assert inc_detail["resolution"] == "auto"
        assert len(inc_detail["timeline"]) >= 3

        summary = client.get("/api/summary").json()
        assert summary["up"] == 1
        assert summary["checks_24h"] == 4
