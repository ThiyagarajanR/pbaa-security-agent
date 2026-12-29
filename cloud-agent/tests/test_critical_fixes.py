"""Regression tests for Critical QA findings C-01, C-02, C-03, and C-04."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.graph.corroboration_node import CorroborationNode
from app.main import create_app
from app.rules.synthesizer import RuleSynthesizer
from app.schemas import DomSignals, EventVerdict, SecurityEvent
from app.storage.memory import InMemoryStore


TOKEN_A = "pbaa_agent_tenant_a"
TOKEN_B = "pbaa_agent_tenant_b"


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _make_client(*, storage_backend: str = "memory") -> TestClient:
    settings = Settings(
        storage_backend=storage_backend,
        reputation_provider="mock",
        agent_tokens={
            _sha256(TOKEN_A): {
                "agent_id": "ext-a",
                "tenant_id": "tenant-alpha",
                "revoked": False,
            },
            _sha256(TOKEN_B): {
                "agent_id": "ext-b",
                "tenant_id": "tenant-beta",
                "revoked": False,
            },
        },
    )
    return TestClient(create_app(settings))


def _event_dict(host: str, *, domain_hash: str | None = None, event_id: str = "evt-1") -> dict:
    return {
        "eventId": event_id,
        "parentEventId": None,
        "originType": "external_untrusted",
        "originSource": "https://referrer.test/path",
        "timestamp": "2026-12-28T12:00:00Z",
        "domainHash": domain_hash or f"sha256:{_sha256(host)}",
        "sbHashPrefixes": [_sha256(f"{host}/")[:8]],
        "sanitizedHost": host,
        "threatCategory": "phishing",
        "hasCanary": False,
        "domSignals": {
            "formActionMismatch": True,
            "hasPasswordField": True,
            "brandClaim": "PayPal",
            "promptInjectionScore": 0.0,
        },
        "localVerdict": "ALLOW_UNCERTAIN",
    }


def test_c01_demo_verify_isolated_from_production_store():
    client = _make_client()

    # Poison attempt via unauthenticated /demo/verify
    r_demo = client.post(
        "/demo/verify",
        json={
            "rulesVersion": "2026.12.28.1",
            "events": [_event_dict("legit-enterprise-sso.com", event_id="demo-poison")],
        },
    )
    assert r_demo.status_code == 200
    assert r_demo.json()["verdicts"][0]["action"] == "BLOCK"
    assert r_demo.json()["ruleDeltaPatch"] is not None

    # Authenticated production /verify-and-sync must NOT see the demo patch
    r_prod = client.post(
        "/verify-and-sync",
        headers={"Authorization": f"Bearer {TOKEN_A}"},
        json={
            "agentId": "ext-a",
            "tenantId": "tenant-alpha",
            "rulesVersion": "2026.12.28.1",
            "events": [],
        },
    )
    assert r_prod.status_code == 200
    assert r_prod.json()["serverRulesVersion"] == "2026.12.28.1"
    assert r_prod.json()["ruleDeltaPatch"] is None


@pytest.mark.asyncio
async def test_c01_synthesizer_blocks_mismatched_and_protected_domain_hashes():
    store = InMemoryStore(initial_version="2026.12.28.1")
    synth = RuleSynthesizer(store, confidence_threshold=0.85)

    # Attempt to sneak sha256("google.com") under sanitizedHost "fake-phish.test"
    google_hash = f"sha256:{_sha256('google.com')}"
    evt = SecurityEvent(
        event_id="evt-mismatch",
        timestamp="2026-12-28T12:00:00Z",
        domain_hash=google_hash,
        sanitized_host="fake-phish.test",
        dom_signals=DomSignals(form_action_mismatch=True, has_password_field=True),
    )
    verdicts = [
        EventVerdict(
            event_id="evt-mismatch", action="BLOCK", confidence=0.99, hop_count=1, reason="test"
        )
    ]
    ver, patch = await synth.synthesize(
        client_rules_version="2026.12.28.1", events=[evt], verdicts=verdicts
    )
    assert ver == "2026.12.28.1"
    assert patch is None


def test_c02_demo_reset_does_not_wipe_production_store_or_crash_gcp():
    client = _make_client(storage_backend="gcp")

    # Commit a real production patch via authenticated agent
    r_prod = client.post(
        "/verify-and-sync",
        headers={"Authorization": f"Bearer {TOKEN_A}"},
        json={
            "agentId": "ext-a",
            "tenantId": "tenant-alpha",
            "rulesVersion": "2026.12.28.1",
            "events": [_event_dict("secure-examplebank-login.test", event_id="prod-1")],
        },
    )
    assert r_prod.status_code == 200
    bumped_ver = r_prod.json()["serverRulesVersion"]
    assert bumped_ver != "2026.12.28.1"

    # Unauthenticated /demo/reset must return 200 (even with GcpStore) and NOT wipe production
    r_reset = client.post("/demo/reset")
    assert r_reset.status_code == 200

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["rulesVersion"] == bumped_ver


@pytest.mark.asyncio
async def test_c03_corroboration_isolated_per_tenant_and_normalizes_query():
    store = InMemoryStore()
    cor = CorroborationNode(store)
    evt = SecurityEvent(
        event_id="evt-a1",
        timestamp="2026-12-28T12:00:00Z",
        origin_source="https://campaign.test/landing?r=1",
        domain_hash=f"sha256:{_sha256('campaign-phish.test')}",
        sanitized_host="campaign-phish.test",
        dom_signals=DomSignals(),
    )
    await store.record_event("ext-a", "tenant-alpha", evt, "BLOCK")

    # Different tenant must see zero signals
    evt_b = evt.model_copy(update={"event_id": "evt-b1"})
    sig_b = await cor.corroborate(evt_b, tenant_id="tenant-beta")
    assert sig_b["seen_domain_count"] == 0
    assert sig_b["prior_blocks"] == 0
    assert sig_b["origin_flagged_count"] == 0

    # Same tenant with different query string (?r=2) still correlates cleanly
    evt_a2 = evt.model_copy(
        update={"event_id": "evt-a2", "origin_source": "https://campaign.test/landing?r=2"}
    )
    sig_a = await cor.corroborate(evt_a2, tenant_id="tenant-alpha")
    assert sig_a["seen_domain_count"] == 1
    assert sig_a["prior_blocks"] == 1
    assert sig_a["origin_flagged_count"] == 1


@pytest.mark.parametrize(
    "raw_body",
    [
        b'{"agentId":"ext-a","events":[{"eventId":"\\ud800"}]}',
        b'{"agentId":"ext-a","health":{"ramMb":NaN},"events":[]}',
        b'{"agentId":"ext-a","health":{"ramMb":Infinity},"events":[]}',
        b'{"agentId":"ext-a","health":{"ramMb":1e309},"events":[]}',
        b'\xef\xbb\xbf{"agentId":"ext-a","events":[{"eventId":"\\ud800"}]}',
        b"[" * 1000 + b"1" + b"]" * 1000,
    ],
)
def test_c04_malformed_json_payloads_return_400_not_500(raw_body: bytes):
    client = _make_client()
    for path in ("/demo/verify", "/verify-and-sync"):
        res = client.post(
            path,
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )
        assert res.status_code == 400
        assert "detail" in res.json()


def test_c04_surrogate_bearer_token_returns_401_not_500():
    from fastapi import HTTPException
    from app.auth import verify_bearer_token

    req = SimpleNamespace(headers={"authorization": "Bearer bad\ud800tok"})
    with pytest.raises(HTTPException) as exc:
        verify_bearer_token(req, Settings())  # type: ignore[arg-type]
    assert exc.value.status_code == 401


def test_h04_null_byte_sanitized_host_rejected_over_http():
    client = _make_client()
    res = client.post(
        "/verify-and-sync",
        headers={"Authorization": f"Bearer {TOKEN_A}"},
        json={
            "agentId": "ext-a",
            "rulesVersion": "2026.12.28.1",
            "events": [_event_dict("evil\x00.google.com", event_id="evt-nul")],
        },
    )
    assert res.status_code == 422
