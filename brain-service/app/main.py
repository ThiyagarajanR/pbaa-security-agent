"""FastAPI entrypoint for the Level-2 Validation Brain microservice."""

from __future__ import annotations

import hmac
import json
import math
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app import __version__
from app.analyzers import run_second_level_validation
from app.llm_reviewer import BrainGeminiReviewer
from app.schemas import (
    AllowlistEntryRequest,
    AllowlistResponse,
    BrainValidateRequest,
    BrainValidateResponse,
    HealthResponse,
    StatsResponse,
    validate_allowlist_host,
)
from app.store import BrainStore

MAX_BODY_BYTES = 512 * 1024  # 512 KB

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def _apply_security_headers(response) -> None:
    for name, value in _SECURITY_HEADERS.items():
        response.headers[name] = value


def _reject_non_finite_constant(value: str):
    raise ValueError(f"Invalid JSON numeric constant: {value}")


def _reject_non_finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("Non-finite float value in JSON payload")
    return parsed


async def require_brain_key(x_brain_key: str | None = Header(default=None, alias="X-Brain-Key")) -> None:
    expected = os.getenv("BRAIN_API_KEY", "").strip()
    if not expected:
        return  # Open in local dev when BRAIN_API_KEY is unset.
    if not x_brain_key or not hmac.compare_digest(x_brain_key.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Brain-Key header.",
        )


def create_app(
    data_dir: Path | None = None,
    gemini_reviewer: BrainGeminiReviewer | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not hasattr(app.state, "store") or app.state.store is None:
            app.state.store = BrainStore(data_dir=data_dir)
        yield

    app = FastAPI(
        title="PBAA Level-2 Validation Brain",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.store = BrainStore(data_dir=data_dir)
    app.state.gemini_reviewer = (
        gemini_reviewer if gemini_reviewer is not None else BrainGeminiReviewer()
    )

    @app.middleware("http")
    async def security_and_size_middleware(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_BODY_BYTES:
                    resp = JSONResponse(
                        status_code=413,
                        content={"detail": "Payload exceeds 512 KB limit."},
                    )
                    _apply_security_headers(resp)
                    return resp
            except ValueError:
                resp = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )
                _apply_security_headers(resp)
                return resp

        if request.method in {"POST", "PUT", "PATCH"}:
            body = await request.body()
            if len(body) > MAX_BODY_BYTES:
                resp = JSONResponse(
                    status_code=413,
                    content={"detail": "Payload exceeds 512 KB limit."},
                )
                _apply_security_headers(resp)
                return resp
            if body:
                try:
                    decoded = body.decode("utf-8-sig")
                    json.loads(
                        decoded,
                        parse_constant=_reject_non_finite_constant,
                        parse_float=_reject_non_finite_float,
                    )
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    resp = JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "Invalid JSON payload."},
                    )
                    _apply_security_headers(resp)
                    return resp

        response = await call_next(request)
        _apply_security_headers(response)
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError):
        safe_errors = []
        for err in exc.errors():
            safe_errors.append(
                {
                    "loc": [str(x) for x in err.get("loc", ())],
                    "msg": str(err.get("msg", "Invalid value")),
                    "type": str(err.get("type", "value_error")),
                }
            )
        resp = JSONResponse(
            status_code=422,
            content={"detail": safe_errors},
        )
        _apply_security_headers(resp)
        return resp

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        store: BrainStore = app.state.store
        reviewer: BrainGeminiReviewer = app.state.gemini_reviewer
        return HealthResponse(
            status="ok",
            service="brain-service",
            version=__version__,
            decisions_logged=store.decisions_logged,
            allowlist_count=store.allowlist_count,
            gemini_enabled=reviewer.enabled,
            gemini_model=reviewer.model,
        )

    @app.post(
        "/validate",
        response_model=BrainValidateResponse,
        dependencies=[Depends(require_brain_key)],
    )
    async def validate_event(payload: BrainValidateRequest) -> BrainValidateResponse:
        start = time.perf_counter()
        store: BrainStore = app.state.store
        reviewer: BrainGeminiReviewer = app.state.gemini_reviewer
        allowlist = await store.get_allowlist_set()
        outcome = run_second_level_validation(payload, allowlist)

        final_action = outcome.action
        final_confidence = outcome.confidence
        findings = list(outcome.findings)
        summary = outcome.summary
        escalated = outcome.escalated
        second_level_triggered = outcome.second_level_triggered
        llm_mode = "deterministic"
        model_used: str | None = None

        # Run Gemini Level-2 review only when not explicitly allowlisted by the user.
        if reviewer.enabled and not outcome.allowlisted_override:
            ai_action, ai_conf, llm_mode, ai_finding, ai_reason = await reviewer.review(
                payload, final_action, final_confidence, findings
            )
            model_used = reviewer.model if llm_mode in {"gemini", "heuristic_override"} else None
            if ai_finding is not None:
                findings.append(ai_finding)
            if llm_mode in {"gemini", "heuristic_override"}:
                second_level_triggered = True
            if ai_action != final_action:
                final_action = ai_action  # type: ignore[assignment]
                escalated = True
            final_confidence = ai_conf
            if ai_reason and llm_mode == "gemini":
                summary = f"{final_action.capitalize()}: {ai_reason}"

        latency_ms = int((time.perf_counter() - start) * 1000)

        await store.record_decision(
            event_id=payload.event_id,
            tenant_id=payload.tenant_id,
            sanitized_host=payload.sanitized_host,
            domain_hash=payload.domain_hash,
            level1_action=payload.level1_action,
            action=final_action,
            confidence=final_confidence,
            escalated=escalated,
            allowlisted_override=outcome.allowlisted_override,
            findings=findings,
            latency_ms=latency_ms,
        )

        return BrainValidateResponse(
            event_id=payload.event_id,
            action=final_action,
            confidence=final_confidence,
            second_level_triggered=second_level_triggered,
            escalated=escalated,
            allowlisted_override=outcome.allowlisted_override,
            summary=summary,
            findings=findings,
            latency_ms=latency_ms,
            model_used=model_used,
            llm_mode=llm_mode,
        )

    @app.get(
        "/stats",
        response_model=StatsResponse,
        dependencies=[Depends(require_brain_key)],
    )
    async def stats() -> StatsResponse:
        store: BrainStore = app.state.store
        data = await store.get_stats()
        return StatsResponse.model_validate(data)

    @app.get(
        "/allowlist",
        response_model=AllowlistResponse,
        dependencies=[Depends(require_brain_key)],
    )
    async def get_allowlist() -> AllowlistResponse:
        store: BrainStore = app.state.store
        hosts = await store.get_allowlist()
        return AllowlistResponse(hosts=hosts, count=len(hosts))

    @app.post(
        "/allowlist",
        response_model=AllowlistResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_brain_key)],
    )
    async def add_allowlist_entry(entry: AllowlistEntryRequest) -> AllowlistResponse:
        store: BrainStore = app.state.store
        hosts = await store.add_allowlist(entry.host)
        return AllowlistResponse(hosts=hosts, count=len(hosts))

    @app.delete(
        "/allowlist/{host}",
        response_model=AllowlistResponse,
        dependencies=[Depends(require_brain_key)],
    )
    async def delete_allowlist_entry(host: str) -> AllowlistResponse:
        try:
            normalized = validate_allowlist_host(host)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        store: BrainStore = app.state.store
        removed = await store.remove_allowlist(normalized)
        if not removed:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Host '{normalized}' not found in allowlist.",
            )
        hosts = await store.get_allowlist()
        return AllowlistResponse(hosts=hosts, count=len(hosts))

    return app


app = create_app()
