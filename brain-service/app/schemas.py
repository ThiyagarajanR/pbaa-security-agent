"""Pydantic v2 camelCase schemas for the Level-2 Validation Brain service."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic.alias_generators import to_camel

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")

OriginType = Literal[
    "user_direct",
    "internal_app",
    "external_untrusted",
    "redirect_chain",
]
BrainAction = Literal["ALLOW", "FLAG", "BLOCK"]
FindingSeverity = Literal["low", "medium", "high", "critical"]


class CamelModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        extra="ignore",
    )


def normalize_host(raw: str) -> str:
    """Normalize a hostname safely, rejecting null bytes and control characters."""
    if not isinstance(raw, str):
        raise ValueError("host must be a string")
    if "\x00" in raw:
        raise ValueError("host must not contain null bytes")
    cleaned = _CTRL_CHARS_RE.sub("", raw).strip().lower()
    if not cleaned:
        return ""
    if "://" in cleaned:
        # Reject non-http(s) schemes when a URL-like value slips in
        scheme, _, rest = cleaned.partition("://")
        if scheme not in {"http", "https"}:
            raise ValueError("unsupported URL scheme in host")
        cleaned = rest
    if "@" in cleaned or "\\" in cleaned:
        raise ValueError("host must not contain userinfo or backslashes")
    # Drop path/query/fragment if present
    for sep in ("/", "?", "#"):
        if sep in cleaned:
            cleaned = cleaned.split(sep, 1)[0]
    # Drop port on non-IPv6 hosts
    if cleaned.count(":") == 1:
        cleaned = cleaned.split(":", 1)[0]
    return cleaned.rstrip(".")


def validate_allowlist_host(raw: str) -> str:
    """Validate and normalize a host submitted to the allowlist endpoints."""
    host = normalize_host(raw)
    if not host:
        raise ValueError("host must not be empty")
    if len(host) > 253:
        raise ValueError("host must be at most 253 characters")
    if not _HOST_RE.match(host):
        raise ValueError("host contains invalid characters")
    return host


class BrainDomSignals(CamelModel):
    form_action_mismatch: bool = False
    has_password_field: bool = False
    brand_claim: str = Field(default="", max_length=512)
    prompt_injection_score: float = Field(default=0.0, ge=0.0, le=1.0, allow_inf_nan=False)
    hidden_text_detected: bool = False
    redirect_hops: int = Field(default=0, ge=0, le=20)
    external_form_action_host: str = Field(default="", max_length=255)
    sample_text: str = Field(default="", max_length=16384)

    @field_validator("external_form_action_host", mode="before")
    @classmethod
    def _check_external_host_null(cls, value):
        if isinstance(value, str) and "\x00" in value:
            raise ValueError("externalFormActionHost must not contain null bytes")
        return value


class BrainValidateRequest(CamelModel):
    event_id: str = Field(..., min_length=1, max_length=128)
    parent_event_id: str | None = Field(default=None, max_length=128)
    tenant_id: str | None = Field(default=None, max_length=128)
    origin_type: OriginType = "user_direct"
    origin_source: str = Field(default="", max_length=2048)
    sanitized_host: str = Field(default="", max_length=255)
    domain_hash: str = Field(default="", max_length=128)
    has_canary: bool = False
    sample_text: str = Field(default="", max_length=16384)
    dom_signals: BrainDomSignals = Field(default_factory=BrainDomSignals)
    level1_action: BrainAction = "ALLOW"
    level1_confidence: float = Field(default=0.5, ge=0.0, le=1.0, allow_inf_nan=False)
    level1_score: float = Field(default=0.0, ge=0.0, le=1.0, allow_inf_nan=False)
    level1_reason: str = Field(default="", max_length=500)

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("eventId must not be whitespace-only")
        if "\x00" in value:
            raise ValueError("eventId must not contain null bytes")
        return value

    @field_validator("sanitized_host", mode="before")
    @classmethod
    def _validate_sanitized_host(cls, value):
        if isinstance(value, str):
            if "\x00" in value:
                raise ValueError("sanitizedHost must not contain null bytes")
            return _CTRL_CHARS_RE.sub("", value).strip()
        return value

    @field_validator("origin_source", mode="before")
    @classmethod
    def _validate_origin_source(cls, value):
        if isinstance(value, str) and "\x00" in value:
            raise ValueError("originSource must not contain null bytes")
        return value


class BrainFinding(CamelModel):
    category: str
    severity: FindingSeverity
    title: str
    detail: str


class BrainValidateResponse(CamelModel):
    event_id: str
    action: BrainAction
    confidence: float = Field(..., ge=0.0, le=1.0, allow_inf_nan=False)
    second_level_triggered: bool
    escalated: bool
    allowlisted_override: bool = False
    summary: str
    findings: list[BrainFinding] = Field(default_factory=list)
    latency_ms: int = 0
    model_used: str | None = None
    llm_mode: str = "deterministic"


class HealthResponse(CamelModel):
    status: str = "ok"
    service: str = "brain-service"
    version: str
    decisions_logged: int
    allowlist_count: int
    gemini_enabled: bool = False
    gemini_model: str = ""


class StatsResponse(CamelModel):
    total_decisions: int
    by_verdict: dict[str, int]
    by_category: dict[str, int]
    allowlist_count: int
    blocked_hosts_count: int


class AllowlistEntryRequest(CamelModel):
    host: str = Field(..., min_length=1, max_length=255)
    reason: str = Field(default="", max_length=200)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        return validate_allowlist_host(value)


class AllowlistResponse(CamelModel):
    hosts: list[str]
    count: int
