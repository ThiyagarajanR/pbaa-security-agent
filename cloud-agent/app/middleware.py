"""ASGI middleware for strict payload size enforcement and trace context."""

from __future__ import annotations

import json
from typing import Callable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .logging_utils import parse_trace_header, project_id_var, trace_id_var


class _PayloadTooLarge(Exception):
    pass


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
        body = json.dumps({"detail": "Payload exceeds maximum allowed size (1 MiB)"}).encode(
            "utf-8"
        )
        await send(
            {
                "type": "http.response.start",
                "status": 413,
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
