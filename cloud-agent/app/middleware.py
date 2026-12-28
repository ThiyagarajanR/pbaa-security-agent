"""ASGI middleware for strict payload size enforcement and trace context."""

from __future__ import annotations

import json
import math
from typing import Callable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .logging_utils import parse_trace_header, project_id_var, trace_id_var


class _PayloadTooLarge(Exception):
    pass


MAX_JSON_DEPTH = 64


def _reject_non_standard_constant(value: str) -> None:
    raise ValueError(f"Non-standard JSON numeric constant disallowed: {value}")


def _check_json_safety(full_body: bytes) -> str | None:
    """Reject lone UTF-16 surrogates, NaN/Infinity, and deeply nested JSON (C-04)."""
    if not full_body:
        return None
    try:
        text = full_body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return "Request body must be valid UTF-8"

    stripped = text.lstrip()
    if not stripped or stripped[0] not in "{[":
        return None

    # Quick linear nesting depth guard before json.loads to avoid RecursionError
    depth = 0
    in_string = False
    escaped = False
    for ch in stripped:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return f"JSON nesting exceeds maximum depth ({MAX_JSON_DEPTH})"
        elif ch in "}]":
            depth = max(0, depth - 1)

    try:
        parsed = json.loads(text, parse_constant=_reject_non_standard_constant)
    except RecursionError:
        return f"JSON nesting exceeds maximum depth ({MAX_JSON_DEPTH})"
    except ValueError as exc:
        if "Non-standard JSON numeric constant" in str(exc):
            return "NaN and Infinity numeric values are not allowed"
        return None  # Let FastAPI return standard 422 JSON decode error details

    # Reject lone UTF-16 surrogates and non-finite floats (e.g. 1e309 -> inf)
    stack = [parsed]
    while stack:
        item = stack.pop()
        if isinstance(item, float) and not math.isfinite(item):
            return "NaN and Infinity numeric values are not allowed"
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return "Lone UTF-16 surrogate characters are not allowed"
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return None


class PayloadSizeLimitMiddleware:
    """Reject HTTP requests whose body exceeds max_bytes with 413 Payload Too Large."""

    def __init__(self, app: ASGIApp, max_bytes: int = 1_048_576) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        if method in {"GET", "HEAD", "OPTIONS"}:
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        content_length_raw = headers.get(b"content-length")
        if content_length_raw is not None:
            try:
                if int(content_length_raw.decode("ascii")) > self.max_bytes:
                    await self._send_413(send)
                    return
            except ValueError:
                pass

        received_bytes = 0
        body_chunks: list[bytes] = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            received_bytes += len(chunk)
            if received_bytes > self.max_bytes:
                await self._send_413(send)
                return
            body_chunks.append(chunk)
            if not message.get("more_body", False):
                break

        full_body = b"".join(body_chunks)
        content_type = headers.get(b"content-type", b"").decode("ascii", errors="ignore").lower()
        if "application/json" in content_type or full_body.lstrip().startswith((b"{", b"[")):
            err = _check_json_safety(full_body)
            if err is not None:
                await self._send_json_error(send, 400, err)
                return

        sent = False

        async def replay_receive() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _send_413(send: Send) -> None:
        await PayloadSizeLimitMiddleware._send_json_error(
            send, 413, "Payload exceeds maximum allowed size (1 MiB)"
        )

    @staticmethod
    async def _send_json_error(send: Send, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class TraceContextMiddleware:
    """Bind X-Cloud-Trace-Context into ContextVar for structured Cloud Logging."""

    def __init__(self, app: ASGIApp, project_id: str) -> None:
        self.app = app
        self.project_id = project_id

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        raw_trace = headers.get(b"x-cloud-trace-context", b"").decode("ascii", errors="ignore")
        trace_tok = trace_id_var.set(parse_trace_header(raw_trace))
        proj_tok = project_id_var.set(self.project_id)
        try:
            await self.app(scope, receive, send)
        finally:
            trace_id_var.reset(trace_tok)
            project_id_var.reset(proj_tok)
