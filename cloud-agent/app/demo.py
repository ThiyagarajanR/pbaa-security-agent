"""Public rate-limited Judge Sandbox endpoints (zero secrets exposed to browser)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import FileResponse

from .auth import SlidingWindowRateLimiter, get_client_ip
from .schemas import CamelModel, SecurityEvent, VerifyAndSyncResponse

STATIC_DIR = Path(__file__).parent / "static"


class DemoVerifyRequest(CamelModel):
    rules_version: str = "2026.12.28.1"
    events: list[SecurityEvent]


def create_demo_router(rate_limiter: SlidingWindowRateLimiter) -> APIRouter:
    router = APIRouter()

    @router.get("/", include_in_schema=False)
    async def serve_sandbox() -> FileResponse:
        return FileResponse(STATIC_DIR / "demo.html", media_type="text/html")

    @router.post("/demo/verify", response_model=VerifyAndSyncResponse)
    async def demo_verify(payload: DemoVerifyRequest, request: Request) -> VerifyAndSyncResponse:
        client_ip = get_client_ip(request)
        allowed, retry_after = rate_limiter.check(f"demo:{client_ip}")
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Demo rate limit exceeded. Please wait before retrying.",
                headers={"Retry-After": str(retry_after)},
            )

        if len(payload.events) > 10:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Demo endpoint accepts at most 10 events per call.",
            )

        state = request.app.state
        current_version = await state.store.get_current_version()
        verdicts = []
        for event in payload.events:
            verdict = await state.graph_engine.evaluate_event(
                event=event,
                agent_id="judge-sandbox",
                tenant_id="sandbox",
                rules_version=current_version,
            )
            verdicts.append(verdict)

        server_version, patch = await state.rule_synthesizer.synthesize(
            client_rules_version=payload.rules_version,
            events=payload.events,
            verdicts=verdicts,
        )
        return VerifyAndSyncResponse(
            server_rules_version=server_version,
            verdicts=verdicts,
            rule_delta_patch=patch,
        )

    @router.post("/demo/reset")
    async def demo_reset(request: Request) -> dict:
        client_ip = get_client_ip(request)
        allowed, retry_after = rate_limiter.check(f"demo_reset:{client_ip}")
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded.",
                headers={"Retry-After": str(retry_after)},
            )
        await request.app.state.store.reset(request.app.state.settings.initial_rules_version)
        return {
            "status": "reset",
            "rulesVersion": request.app.state.settings.initial_rules_version,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    return router
