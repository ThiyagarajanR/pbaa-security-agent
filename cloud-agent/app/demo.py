"""Public rate-limited Judge Sandbox endpoints (zero secrets exposed to browser)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import FileResponse
from pydantic import Field

from .auth import SlidingWindowRateLimiter, get_client_ip
from .schemas import CamelModel, EventVerdict, SecurityEvent, VerifyAndSyncResponse

STATIC_DIR = Path(__file__).parent / "static"
BATCH_CONCURRENCY = 5
BATCH_TIMEOUT_SEC = 24.0


class DemoVerifyRequest(CamelModel):
    rules_version: str = Field(default="2026.12.28.1", max_length=64)
    events: list[SecurityEvent]


def create_demo_router(rate_limiter: SlidingWindowRateLimiter) -> APIRouter:
    router = APIRouter()

    @router.get("/", include_in_schema=False)
    async def serve_sandbox() -> FileResponse:
        return FileResponse(STATIC_DIR / "demo.html", media_type="text/html")

    @router.post("/demo/verify", response_model=VerifyAndSyncResponse)
    async def demo_verify(payload: DemoVerifyRequest, request: Request) -> VerifyAndSyncResponse:
        if len(payload.events) > 10:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Demo endpoint accepts at most 10 events per call.",
            )

        state = request.app.state
        client_ip = get_client_ip(request, trusted_proxy_hops=state.settings.trusted_proxy_hops)
        allowed, retry_after = rate_limiter.check(f"demo:{client_ip}")
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Demo rate limit exceeded. Please wait before retrying.",
                headers={"Retry-After": str(retry_after)},
            )

        current_version = await state.demo_store.get_current_version()
        batch = payload.events
        sem = asyncio.Semaphore(BATCH_CONCURRENCY)
        results: list[EventVerdict | None] = [None] * len(batch)

        async def _eval_one(idx: int, ev: SecurityEvent) -> None:
            async with sem:
                results[idx] = await state.demo_graph_engine.evaluate_event(
                    event=ev,
                    agent_id="judge-sandbox",
                    tenant_id="sandbox",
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

        server_version, patch = await state.demo_rule_synthesizer.synthesize(
            client_rules_version=payload.rules_version,
            events=batch,
            verdicts=verdicts,
            tenant_id="sandbox",
            agent_id="judge-sandbox",
        )
        return VerifyAndSyncResponse(
            server_rules_version=server_version,
            verdicts=verdicts,
            rule_delta_patch=patch,
        )

    @router.post("/demo/reset")
    async def demo_reset(request: Request) -> dict:
        state = request.app.state
        client_ip = get_client_ip(request, trusted_proxy_hops=state.settings.trusted_proxy_hops)
        allowed, retry_after = rate_limiter.check(f"demo_reset:{client_ip}")
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded.",
                headers={"Retry-After": str(retry_after)},
            )
        await state.demo_store.reset(state.settings.initial_rules_version)
        return {
            "status": "reset",
            "rulesVersion": state.settings.initial_rules_version,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

    return router
