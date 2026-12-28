"""Canonical Pydantic v2 camelCase HTTP API contracts."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel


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
    prompt_injection_score: float = Field(default=0.0, ge=0.0, le=1.0)
    hidden_text_detected: bool = False
    redirect_hops: int = Field(default=0, ge=0, le=20)
    external_form_action_host: str = Field(default="", max_length=255)


class HealthMetrics(CamelModel):
    ram_mb: float = Field(default=0.0, ge=0.0)
    rule_eval_latency_ms: float = Field(default=0.0, ge=0.0)
    queue_depth: int = Field(default=0, ge=0)
    fail_open_count: int = Field(default=0, ge=0)
    uptime_sec: float = Field(default=0.0, ge=0.0)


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


class VerifyAndSyncRequest(CamelModel):
    agent_id: str = Field(..., min_length=1, max_length=128)
    tenant_id: str = Field(default="org-default", min_length=1, max_length=128)
    agent_version: str = Field(default="0.1.0", max_length=32)
    rules_version: str = Field(default="0.0.0.0", max_length=64)
    health: HealthMetrics = Field(default_factory=HealthMetrics)
    events: list[SecurityEvent] = Field(default_factory=list, max_length=50)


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
