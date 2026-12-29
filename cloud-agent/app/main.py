"""PBAA Cloud Reasoning & Orchestrator Agent — FastAPI entry point."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.staticfiles import StaticFiles

from .auth import AuthenticatedAgent, SlidingWindowRateLimiter, get_client_ip, verify_bearer_token
from .config import Settings
from .demo import create_demo_router
from .graph.brain_client import BrainClient
from .graph.engine import GraphEngine
from .logging_utils import log_event
from .middleware import PayloadSizeLimitMiddleware, TraceContextMiddleware
from .rules.synthesizer import RuleSynthesizer
from .schemas import (
    EventVerdict,
    HealthResponse,
    SecurityEvent,
    VerifyAndSyncRequest,
    VerifyAndSyncResponse,
)
from .storage.gcp import GcpStore
from .storage.memory import InMemoryStore

STATIC_DIR = Path(__file__).parent / "static"
BATCH_CONCURRENCY = 5
BATCH_TIMEOUT_SEC = 24.0


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()

    if cfg.storage_backend == "gcp":
        store = GcpStore(
            project_id=cfg.google_cloud_project,
            firestore_collection=cfg.firestore_collection,
            gcs_bucket_name=cfg.gcs_bucket_name,
            initial_version=cfg.initial_rules_version,
        )
    else:
        store = InMemoryStore(
            initial_version=cfg.initial_rules_version,
            jsonl_path=cfg.telemetry_jsonl_path,
        )

    brain_client = BrainClient(cfg)
    graph_engine = GraphEngine(cfg, store, brain_client=brain_client)
    rule_synthesizer = RuleSynthesizer(
        store,
        confidence_threshold=cfg.patch_confidence_threshold,
        min_quorum=cfg.patch_min_quorum,
    )

    # Isolated public Judge Sandbox state — never shares production store or paid APIs (C-01 / C-02).
    demo_cfg = replace(
        cfg,
        gemini_api_key="",
        reputation_provider="mock",
        storage_backend="memory",
        web_risk_api_key="",
        safe_browsing_api_key="",
        brain_service_url="",
        brain_api_key="",
    )
    demo_store = InMemoryStore(initial_version=cfg.initial_rules_version)
    demo_graph_engine = GraphEngine(demo_cfg, demo_store)
    demo_rule_synthesizer = RuleSynthesizer(
        demo_store, confidence_threshold=cfg.patch_confidence_threshold
    )

    agent_rate_limiter = SlidingWindowRateLimiter(limit_per_minute=cfg.rate_limit_per_min)
    demo_rate_limiter = SlidingWindowRateLimiter(limit_per_minute=cfg.demo_rate_limit_per_min)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        log_event(
            message="PBAA Cloud Reasoning Agent started",
            stage="startup",
            severity="INFO",
            reputation_provider=cfg.reputation_provider,
            storage_backend=cfg.storage_backend,
            rules_version=await store.get_current_version(),
            gemini_enabled=bool(cfg.gemini_api_key),
            brain_enabled=brain_client.enabled,
        )
        yield
        await graph_engine.reputation_node.aclose()
        await brain_client.aclose()

    app = FastAPI(
        title="PBAA Hybrid Browser Security Agent — Cloud Reasoning API",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.store = store
    app.state.graph_engine = graph_engine
    app.state.rule_synthesizer = rule_synthesizer
    app.state.demo_store = demo_store
    app.state.demo_graph_engine = demo_graph_engine
    app.state.demo_rule_synthesizer = demo_rule_synthesizer
    app.state.agent_rate_limiter = agent_rate_limiter
    app.state.demo_rate_limiter = demo_rate_limiter

    app.add_middleware(TraceContextMiddleware, project_id=cfg.google_cloud_project)
    app.add_middleware(PayloadSizeLimitMiddleware, max_bytes=cfg.max_payload_bytes)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        return response

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    app.include_router(create_demo_router(demo_rate_limiter))

    def _require_agent(request: Request) -> AuthenticatedAgent:
        return verify_bearer_token(request, cfg)

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        current_version = await store.get_current_version()
        return HealthResponse(
            status="ok",
            rules_version=current_version,
            reputation_provider=cfg.reputation_provider,
        )

    @app.post("/verify-and-sync", response_model=VerifyAndSyncResponse)
    async def verify_and_sync(
        request: Request,
        payload: VerifyAndSyncRequest,
        auth_agent: AuthenticatedAgent = Depends(_require_agent),
    ) -> VerifyAndSyncResponse:
        # Prevent body spoofing of agentId / tenantId
        if payload.agent_id != auth_agent.agent_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="agentId in request body does not match Bearer token binding",
            )
        if payload.tenant_id is not None and payload.tenant_id != auth_agent.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="tenantId in request body does not match Bearer token binding",
            )

        # Check agent: limit first; only consume ip: bucket if agent: passes (M-03).
        agent_key = f"agent:{auth_agent.agent_id}"
        allowed_agent, retry_a = agent_rate_limiter.check(agent_key)
        if not allowed_agent:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded",
                headers={"Retry-After": str(retry_a)},
            )

        client_ip = get_client_ip(request, trusted_proxy_hops=cfg.trusted_proxy_hops)
        allowed_ip, retry_ip = agent_rate_limiter.check(f"ip:{client_ip}")
        if not allowed_ip:
            agent_rate_limiter.refund(agent_key)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded",
                headers={"Retry-After": str(retry_ip)},
            )

        current_version = await store.get_current_version()
        batch = payload.events[: cfg.max_events_per_batch]
        sem = asyncio.Semaphore(BATCH_CONCURRENCY)
        results: list[EventVerdict | None] = [None] * len(batch)

        async def _eval_one(idx: int, ev: SecurityEvent) -> None:
            async with sem:
                results[idx] = await graph_engine.evaluate_event(
                    event=ev,
                    agent_id=auth_agent.agent_id,
                    tenant_id=auth_agent.tenant_id,
                    rules_version=current_version,
                )

        tasks = [asyncio.create_task(_eval_one(i, ev)) for i, ev in enumerate(batch)]
        try:
            await asyncio.wait_for(asyncio.gather(*tasks), timeout=BATCH_TIMEOUT_SEC)
        except asyncio.TimeoutError:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        verdicts: list[EventVerdict] = []
        for idx, ev in enumerate(batch):
            res_v = results[idx]
            if res_v is None:
                res_v = EventVerdict(
                    event_id=ev.event_id,
                    action="FLAG",
                    confidence=0.60,
                    hop_count=1,
                    reason="Batch deadline exceeded; returned deterministic safe fallback.",
                    timeout_fallback=True,
                    reputation_status="UNKNOWN",
                )
            verdicts.append(res_v)

        server_version, patch = await rule_synthesizer.synthesize(
            client_rules_version=payload.rules_version,
            events=batch,
            verdicts=verdicts,
            tenant_id=auth_agent.tenant_id,
            agent_id=auth_agent.agent_id,
        )

        log_event(
            message="Sync request completed",
            stage="sync",
            severity="INFO",
            agent_id=auth_agent.agent_id,
            tenant_id=auth_agent.tenant_id,
            client_rules_version=payload.rules_version,
            rule_set_version=server_version,
            event_count=len(verdicts),
            patch_emitted=patch is not None,
            fail_open_count=payload.health.fail_open_count,
        )

        return VerifyAndSyncResponse(
            server_rules_version=server_version,
            verdicts=verdicts,
            rule_delta_patch=patch,
        )

    return app


app = create_app()
