"""PBAA Cloud Reasoning & Orchestrator Agent — FastAPI entry point."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.staticfiles import StaticFiles

from .auth import SlidingWindowRateLimiter, get_client_ip, verify_bearer_token
from .config import Settings
from .demo import create_demo_router
from .graph.engine import GraphEngine
from .logging_utils import log_event
from .middleware import PayloadSizeLimitMiddleware, TraceContextMiddleware
from .rules.synthesizer import RuleSynthesizer
from .schemas import HealthResponse, VerifyAndSyncRequest, VerifyAndSyncResponse
from .storage.gcp import GcpStore
from .storage.memory import InMemoryStore

STATIC_DIR = Path(__file__).parent / "static"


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

    graph_engine = GraphEngine(cfg, store)
    rule_synthesizer = RuleSynthesizer(
        store, confidence_threshold=cfg.patch_confidence_threshold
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
        )
        yield

    app = FastAPI(
        title="PBAA Hybrid Browser Security Agent — Cloud Reasoning API",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.store = store
    app.state.graph_engine = graph_engine
    app.state.rule_synthesizer = rule_synthesizer
    app.state.agent_rate_limiter = agent_rate_limiter
    app.state.demo_rate_limiter = demo_rate_limiter

    app.add_middleware(TraceContextMiddleware, project_id=cfg.google_cloud_project)
    app.add_middleware(PayloadSizeLimitMiddleware, max_bytes=cfg.max_payload_bytes)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    app.include_router(create_demo_router(demo_rate_limiter))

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
        payload: VerifyAndSyncRequest, request: Request
    ) -> VerifyAndSyncResponse:
        auth_agent = verify_bearer_token(request, cfg)

        # Prevent body spoofing of agentId / tenantId
        if payload.agent_id != auth_agent.agent_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="agentId in request body does not match Bearer token binding",
            )
        if payload.tenant_id and payload.tenant_id != auth_agent.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="tenantId in request body does not match Bearer token binding",
            )

        client_ip = get_client_ip(request)
        allowed_agent, retry_a = agent_rate_limiter.check(f"agent:{auth_agent.agent_id}")
        allowed_ip, retry_ip = agent_rate_limiter.check(f"ip:{client_ip}")
        if not allowed_agent or not allowed_ip:
            retry_after = max(retry_a, retry_ip)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded",
                headers={"Retry-After": str(retry_after)},
            )

        current_version = await store.get_current_version()
        verdicts = []
        for event in payload.events[: cfg.max_events_per_batch]:
            verdict = await graph_engine.evaluate_event(
                event=event,
                agent_id=auth_agent.agent_id,
                tenant_id=auth_agent.tenant_id,
                rules_version=current_version,
            )
            verdicts.append(verdict)

        server_version, patch = await rule_synthesizer.synthesize(
            client_rules_version=payload.rules_version,
            events=payload.events[: cfg.max_events_per_batch],
            verdicts=verdicts,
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
