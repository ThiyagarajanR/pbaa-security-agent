"""Constant-time Bearer token authentication and sliding-window rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from collections import deque
from dataclasses import dataclass

from fastapi import HTTPException, Request, status

from .config import Settings


@dataclass(frozen=True)
class AuthenticatedAgent:
    agent_id: str
    tenant_id: str
    token_hash: str


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter (MVP)."""

    def __init__(self, limit_per_minute: int = 60, window_sec: float = 60.0) -> None:
        self.limit_per_minute = max(1, limit_per_minute)
        self.window_sec = window_sec
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_sec)."""
        now = time.monotonic()
        cutoff = now - self.window_sec
        bucket = self._buckets.setdefault(key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.limit_per_minute:
            retry_after = max(1, math.ceil(self.window_sec - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0

    def reset(self) -> None:
        self._buckets.clear()


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def verify_bearer_token(request: Request, settings: Settings) -> AuthenticatedAgent:
    auth_header = request.headers.get("authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    raw_token = auth_header[7:].strip()
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    candidate_hash = hash_token(raw_token)
    matched_meta: dict | None = None
    matched_hash: str = ""
    for stored_hash, meta in settings.agent_tokens.items():
        if hmac.compare_digest(candidate_hash, stored_hash):
            matched_meta = meta
            matched_hash = stored_hash

    if matched_meta is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if matched_meta.get("revoked"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token has been revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    agent_id = matched_meta.get("agent_id", "")
    tenant_id = matched_meta.get("tenant_id", "org-default")
    if not agent_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token is missing agent binding",
        )
    return AuthenticatedAgent(agent_id=agent_id, tenant_id=tenant_id, token_hash=matched_hash)


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",", 1)[0].strip()
    return request.client.host if request.client else "unknown"
