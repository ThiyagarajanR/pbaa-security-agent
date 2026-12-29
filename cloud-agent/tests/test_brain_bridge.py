"""Tests for the optional fail-open Level-2 brain-service bridge."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

import httpx
from fastapi.testclient import TestClient

from app.config import Settings
from app.graph.brain_client import BrainClient
from app.graph.context_node import ContextScore
from app.graph.engine import GraphEngine
from app.main import create_app
from app.schemas import DomSignals, EventVerdict, SecurityEvent
from app.storage.memory import InMemoryStore


def _make_event(**overrides) -> SecurityEvent:
    base = {
        "eventId": "ev-brain-001",
        "parentEventId": None,
        "originType": "external_untrusted",
        "originSource": "https://referrer.example/article",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "domainHash": "sha256:abcdef1234567890abcdef1234567890",
        "sanitizedHost": "portal.example.org",
        "threatCategory": "unknown",
        "hasCanary": False,
        "domSignals": DomSignals(
            form_action_mismatch=False,
            has_password_field=False,
            brand_claim="",
            prompt_injection_score=0.0,
            hidden_text_detected=False,
            redirect_hops=0,
            external_form_action_host="",
        ),
        "localVerdict": "ALLOW_UNCERTAIN",
    }
    base.update(overrides)
    return SecurityEvent(**base)


def test_brain_client_disabled_by_default() -> None:
    cfg = Settings()
    assert cfg.brain_service_url == ""
    assert cfg.brain_api_key == ""
    assert cfg.brain_timeout_sec == 2.5

    client = BrainClient(cfg)
    assert client.enabled is False

    store = InMemoryStore(initial_version="2026.12.28.1")
    engine = GraphEngine(cfg, store, brain_client=client)
    ev = _make_event(hasCanary=True)

    verdict = asyncio.run(
        engine.evaluate_event(
            event=ev,
            agent_id="ext-001",
            tenant_id="org-default",
            rules_version="2026.12.28.1",
        )
    )
    assert verdict.action in {"ALLOW", "FLAG", "BLOCK"}
    assert all(step.get("node") != "brain_validate" for step in verdict.trace)

    l2_result = asyncio.run(
        client.validate(ev, ContextScore(), verdict, tenant_id="org-default")
    )
    assert l2_result is None
    asyncio.run(client.aclose())


def test_brain_bridge_escalates_allow_to_block_with_canonical_payload() -> None:
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "action": "BLOCK",
                "confidence": 0.94,
                "reason": "Level-2 detected obfuscated prompt-injection payload.",
                "secondLevelTriggered": True,
                "escalated": True,
                "allowlistedOverride": False,
            },
        )

    cfg = Settings(
        brain_service_url="http://brain.internal:8090/",
        brain_api_key="secret-brain-key",
        brain_timeout_sec=1.5,
    )
    client = BrainClient(cfg, transport=httpx.MockTransport(handler))
    store = InMemoryStore(initial_version="2026.12.28.1")
    engine = GraphEngine(cfg, store, brain_client=client)

    # Ambiguous event with canary so Level-1 doesn't short-circuit to protected ALLOW
    # and triggers Level-2 validation.
    ev = _make_event(
        eventId="ev-obf-001",
        parentEventId="ev-root-001",
        sanitizedHost="docs-helper.example.net",
        hasCanary=True,
        domSignals=DomSignals(hidden_text_detected=True, prompt_injection_score=0.20),
    )

    async def _run():
        try:
            return await engine.evaluate_event(
                event=ev,
                agent_id="ext-001",
                tenant_id="org-alpha",
                rules_version="2026.12.28.1",
            )
        finally:
            await client.aclose()

    verdict = asyncio.run(_run())
    assert verdict.action == "BLOCK"
    assert verdict.confidence == 0.94
    assert "obfuscated prompt-injection" in verdict.reason

    assert captured["url"] == "http://brain.internal:8090/validate"
    assert captured["headers"].get("x-brain-key") == "secret-brain-key"
    body = captured["body"]
    for key in (
        "eventId",
        "parentEventId",
        "tenantId",
        "originType",
        "originSource",
        "sanitizedHost",
        "domainHash",
        "hasCanary",
        "domSignals",
        "level1Action",
        "level1Confidence",
        "level1Score",
        "level1Reason",
    ):
        assert key in body, f"missing canonical payload key: {key}"
    assert body["eventId"] == "ev-obf-001"
    assert body["parentEventId"] == "ev-root-001"
    assert body["tenantId"] == "org-alpha"
    assert body["hasCanary"] is True

    brain_steps = [s for s in verdict.trace if s.get("node") == "brain_validate"]
    assert len(brain_steps) == 1
    assert brain_steps[0]["action"] == "BLOCK"
    assert brain_steps[0]["finalAction"] == "BLOCK"
    assert brain_steps[0]["escalated"] is True


def test_brain_bridge_fail_open_on_timeout_and_errors() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout", request=request)

    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "brain overloaded"})

    def connect_err_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    cfg = Settings(brain_service_url="http://brain.internal:8090", brain_timeout_sec=0.5)
    ev = _make_event(
        eventId="ev-failopen-001",
        sanitizedHost="unknown-site.example.org",
        domSignals=DomSignals(form_action_mismatch=True, has_password_field=False),
    )

    for handler in (timeout_handler, error_handler, connect_err_handler):
        client = BrainClient(cfg, transport=httpx.MockTransport(handler))
        store = InMemoryStore(initial_version="2026.12.28.1")
        engine = GraphEngine(cfg, store, brain_client=client)

        async def _run():
            try:
                return await engine.evaluate_event(
                    event=ev,
                    agent_id="ext-001",
                    tenant_id="org-default",
                    rules_version="2026.12.28.1",
                )
            finally:
                await client.aclose()

        verdict = asyncio.run(_run())
        assert verdict.action in {"ALLOW", "FLAG", "BLOCK"}
        assert all(s.get("node") != "brain_validate" for s in verdict.trace)


def test_brain_bridge_respects_explicit_allowlisted_override_only() -> None:
    def override_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "action": "ALLOW",
                "confidence": 0.91,
                "reason": "Tenant allowlist override applied.",
                "secondLevelTriggered": True,
                "escalated": False,
                "allowlistedOverride": True,
            },
        )

    def downgrade_without_override_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "action": "ALLOW",
                "confidence": 0.65,
                "reason": "Unsure; suggests allow.",
                "secondLevelTriggered": True,
                "escalated": False,
                "allowlistedOverride": False,
            },
        )

    cfg = Settings(brain_service_url="http://brain.internal:8090")
    ev = _make_event(
        eventId="ev-block-001",
        sanitizedHost="secure-corp-login.example",
        localVerdict="BLOCK",
    )

    # Case 1: explicit allowlistedOverride=True downgrades BLOCK -> ALLOW
    client_override = BrainClient(cfg, transport=httpx.MockTransport(override_handler))
    engine_override = GraphEngine(cfg, InMemoryStore(), brain_client=client_override)

    async def _run_override():
        try:
            return await engine_override.evaluate_event(
                event=ev,
                agent_id="ext-001",
                tenant_id="org-default",
                rules_version="2026.12.28.1",
            )
        finally:
            await client_override.aclose()

    v_override = asyncio.run(_run_override())
    assert v_override.action == "ALLOW"
    assert v_override.confidence == 0.91
    assert "allowlist override" in v_override.reason.lower()
    assert any(
        s.get("node") == "brain_validate" and s.get("allowlistedOverride") is True
        for s in v_override.trace
    )

    # Case 2: without allowlistedOverride=True, stricter Level-1 BLOCK is preserved
    client_no_override = BrainClient(
        cfg, transport=httpx.MockTransport(downgrade_without_override_handler)
    )
    engine_no_override = GraphEngine(cfg, InMemoryStore(), brain_client=client_no_override)

    async def _run_no_override():
        try:
            return await engine_no_override.evaluate_event(
                event=ev,
                agent_id="ext-001",
                tenant_id="org-default",
                rules_version="2026.12.28.1",
            )
        finally:
            await client_no_override.aclose()

    v_no_override = asyncio.run(_run_no_override())
    assert v_no_override.action == "BLOCK"
    assert any(
        s.get("node") == "brain_validate"
        and s.get("action") == "ALLOW"
        and s.get("finalAction") == "BLOCK"
        for s in v_no_override.trace
    )


def test_create_app_wires_brain_client_and_isolates_demo() -> None:
    cfg = Settings(
        brain_service_url="http://brain.internal:8090",
        brain_api_key="test-key",
    )
    app = create_app(cfg)
    assert app.state.graph_engine.brain_client is not None
    assert app.state.graph_engine.brain_client.enabled is True
    assert app.state.demo_graph_engine.brain_client is None

    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
