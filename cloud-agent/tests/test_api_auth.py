"""Auth, spoofing, payload cap, rate-limit, and health endpoint tests."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


RAW_TOKEN = "pbaa_agent_test_001"
REVOKED_TOKEN = "pbaa_agent_revoked_001"


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _make_app(rate_limit: int = 60) -> TestClient:
    settings = Settings(
        agent_tokens={
            _sha256(RAW_TOKEN): {
                "agent_id": "ext-001",
                "tenant_id": "org-default",
                "revoked": False,
            },
            _sha256(REVOKED_TOKEN): {
                "agent_id": "ext-002",
                "tenant_id": "org-default",
                "revoked": True,
            },
        },
        rate_limit_per_min=rate_limit,
        reputation_provider="mock",
    )
    return TestClient(create_app(settings))


def _valid_payload(agent_id: str = "ext-001", tenant_id: str = "org-default") -> dict:
    return {
        "agentId": agent_id,
        "tenantId": tenant_id,
        "agentVersion": "0.1.0",
        "rulesVersion": "2026.12.28.1",
        "health": {
            "ramMb": 24.5,
            "ruleEvalLatencyMs": 1.2,
            "queueDepth": 0,
            "failOpenCount": 0,
            "uptimeSec": 120,
        },
        "events": [
            {
                "eventId": "evt-1",
                "parentEventId": None,
                "originType": "user_direct",
                "originSource": "https://github.com",
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "domainHash": f"sha256:{_sha256('github.com')}",
                "sbHashPrefixes": [],
                "sanitizedHost": "github.com",
                "threatCategory": "unknown",
                "hasCanary": False,
                "domSignals": {
                    "formActionMismatch": False,
                    "hasPasswordField": False,
                    "brandClaim": "GitHub",
                    "promptInjectionScore": 0.0,
                },
                "localVerdict": "ALLOW_UNCERTAIN",
            }
        ],
    }


def test_health_public():
    client = _make_app()
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert "rulesVersion" in body
    assert body["reputationProvider"] == "mock"


def test_judge_sandbox_serves_html():
    client = _make_app()
    res = client.get("/")
    assert res.status_code == 200
    assert "PBAA Browser Safety" in res.text


def test_verify_and_sync_requires_token():
    client = _make_app()
    res = client.post("/verify-and-sync", json=_valid_payload())
    assert res.status_code == 401


def test_verify_and_sync_rejects_bad_and_revoked_token():
    client = _make_app()
    r1 = client.post(
        "/verify-and-sync",
        json=_valid_payload(),
        headers={"Authorization": "Bearer wrong_token"},
    )
    assert r1.status_code == 401

    r2 = client.post(
        "/verify-and-sync",
        json=_valid_payload(agent_id="ext-002"),
        headers={"Authorization": f"Bearer {REVOKED_TOKEN}"},
    )
    assert r2.status_code == 401


def test_verify_and_sync_rejects_spoofed_agent_id_and_tenant():
    client = _make_app()
    r1 = client.post(
        "/verify-and-sync",
        json=_valid_payload(agent_id="ext-999"),
        headers={"Authorization": f"Bearer {RAW_TOKEN}"},
    )
    assert r1.status_code == 403

    r2 = client.post(
        "/verify-and-sync",
        json=_valid_payload(tenant_id="org-evil"),
        headers={"Authorization": f"Bearer {RAW_TOKEN}"},
    )
    assert r2.status_code == 403


def test_verify_and_sync_valid_request():
    client = _make_app()
    res = client.post(
        "/verify-and-sync",
        json=_valid_payload(),
        headers={"Authorization": f"Bearer {RAW_TOKEN}"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["verdicts"][0]["action"] == "ALLOW"
    assert data["serverRulesVersion"] == "2026.12.28.1"


def test_payload_over_1mb_returns_413():
    client = _make_app()
    oversized = "x" * (1_048_576 + 100)
    res = client.post(
        "/verify-and-sync",
        content=oversized,
        headers={
            "Authorization": f"Bearer {RAW_TOKEN}",
            "Content-Type": "application/json",
        },
    )
    assert res.status_code == 413


def test_rate_limit_returns_429():
    client = _make_app(rate_limit=3)
    headers = {"Authorization": f"Bearer {RAW_TOKEN}"}
    for _ in range(3):
        r = client.post("/verify-and-sync", json=_valid_payload(), headers=headers)
        assert r.status_code == 200
    r4 = client.post("/verify-and-sync", json=_valid_payload(), headers=headers)
    assert r4.status_code == 429
    assert "retry-after" in {k.lower() for k in r4.headers.keys()}


def test_demo_verify_end_to_end_two_visit_flow():
    client = _make_app()
    host = "secure-examplebank-login.test"
    event = {
        "eventId": "demo-evt-1",
        "parentEventId": None,
        "originType": "external_untrusted",
        "originSource": "https://sandbox.local",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "domainHash": f"sha256:{_sha256(host)}",
        "sbHashPrefixes": [_sha256(f"{host}/")[:8]],
        "sanitizedHost": host,
        "threatCategory": "phishing",
        "hasCanary": False,
        "domSignals": {
            "formActionMismatch": True,
            "hasPasswordField": True,
            "brandClaim": "ExampleBank",
            "promptInjectionScore": 0.0,
        },
        "localVerdict": "ALLOW_UNCERTAIN",
    }
    res = client.post(
        "/demo/verify",
        json={"rulesVersion": "2026.12.28.1", "events": [event]},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["verdicts"][0]["action"] == "BLOCK"
    assert data["ruleDeltaPatch"] is not None
    assert host in data["ruleDeltaPatch"]["addDomains"]
    assert data["serverRulesVersion"] != "2026.12.28.1"
    assert data["ruleDeltaPatch"]["newVersion"] == data["serverRulesVersion"]
