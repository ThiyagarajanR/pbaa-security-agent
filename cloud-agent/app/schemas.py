"""Canonical Pydantic v2 camelCase HTTP API contracts."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic.alias_generators import to_camel

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


class CamelModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        extra="ignore",
    )


OriginType = Literal[
    "user_direct",
    "internal_app",
    "external_untrusted",
    "redirect_chain",
]
LocalVerdict = Literal["ALLOW", "FLAG", "BLOCK", "ALLOW_UNCERTAIN"]
CloudAction = Literal["ALLOW", "FLAG", "BLOCK"]


class DomSignals(CamelModel):
    form_action_mismatch: bool = False
    has_password_field: bool = False
    brand_claim: str = Field(default="", max_length=120)
    prompt_injection_score: float = Field(default=0.0, ge=0.0, le=1.0, allow_inf_nan=False)
    hidden_text_detected: bool = False
    redirect_hops: int = Field(default=0, ge=0, le=20)
    external_form_action_host: str = Field(default="", max_length=255)


class HealthMetrics(CamelModel):
    ram_mb: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    rule_eval_latency_ms: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    queue_depth: int = Field(default=0, ge=0)
    fail_open_count: int = Field(default=0, ge=0)
    uptime_sec: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)


class SecurityEvent(CamelModel):
    event_id: str = Field(..., min_length=1, max_length=128)
    parent_event_id: str | None = Field(default=None, max_length=128)
    origin_type: OriginType = "user_direct"
    origin_source: str = Field(default="", max_length=512)
    timestamp: str = Field(..., min_length=1, max_length=64)
    domain_hash: str = Field(..., min_length=8, max_length=128)
    sb_hash_prefixes: list[str] = Field(default_factory=list, max_length=16)
    sanitized_host: str = Field(default="", max_length=255)
    threat_category: str = Field(default="unknown", max_length=64)
    has_canary: bool = False
    dom_signals: DomSignals = Field(default_factory=DomSignals)
    local_verdict: LocalVerdict = "ALLOW_UNCERTAIN"

    @field_validator("event_id")
    @classmethod
    def _validate_event_id_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("eventId must not be whitespace-only")
        return value

    @field_validator("sanitized_host", mode="before")
    @classmethod
    def _strip_host_control_chars(cls, value):
        if isinstance(value, str):
            if "\x00" in value:
                raise ValueError("sanitizedHost must not contain null bytes")
            return _CTRL_CHARS_RE.sub("", value)
        return value

    @field_validator("sb_hash_prefixes")
    @classmethod
    def _validate_sb_hash_prefixes(cls, value: list[str]) -> list[str]:
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("sbHashPrefixes items must be non-empty strings")
            if len(item) > 64:
                raise ValueError("sbHashPrefixes items must be at most 64 characters")
        return value


class VerifyAndSyncRequest(CamelModel):
    agent_id: str = Field(..., min_length=1, max_length=128)
    tenant_id: str | None = Field(default=None, min_length=1, max_length=128)
    agent_version: str = Field(default="0.1.0", max_length=32)
    rules_version: str = Field(default="0.0.0.0", max_length=64)
    health: HealthMetrics = Field(default_factory=HealthMetrics)
    events: list[SecurityEvent] = Field(default_factory=list, max_length=50)

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("agentId must not be whitespace-only")
        return value

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant_id_non_blank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("tenantId must not be whitespace-only")
        return value


class EventVerdict(CamelModel):
    event_id: str
    action: CloudAction
    confidence: float = Field(..., ge=0.0, le=1.0)
    hop_count: int = Field(..., ge=0, le=2)
    reason: str = Field(..., max_length=500)
    timeout_fallback: bool = False
    reputation_status: str = "UNKNOWN"
    latency_ms: int = 0
    trace: list[dict] = Field(default_factory=list)


class RuleRegexEntry(CamelModel):
    rule_id: str
    pattern: str
    category: str = "phishing"
    action: Literal["BLOCK", "FLAG"] = "BLOCK"


class RuleDeltaPatch(CamelModel):
    patch_id: str
    base_version: str
    new_version: str
    add_domain_hashes: list[str] = Field(default_factory=list)
    add_domains: list[str] = Field(default_factory=list)
    add_regex: list[RuleRegexEntry] = Field(default_factory=list)
    remove_rule_ids: list[str] = Field(default_factory=list)


class VerifyAndSyncResponse(CamelModel):
    server_rules_version: str
    verdicts: list[EventVerdict] = Field(default_factory=list)
    rule_delta_patch: RuleDeltaPatch | None = None


class HealthResponse(CamelModel):
    status: str = "ok"
    rules_version: str
    reputation_provider: str


class GeminiTriageOutput(BaseModel):
    """Strict structured output schema enforced on Gemini verification calls."""

    action: CloudAction
    confidence: float = Field(..., ge=0.0, le=1.0)
    reason: str = Field(..., max_length=320)
    threat_category: Literal[
        "benign",
        "phishing",
        "prompt_injection",
        "malware",
        "suspicious_redirect",
        "unknown",
    ] = "unknown"
