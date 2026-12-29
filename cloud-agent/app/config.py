"""Typed configuration loaded from environment variables."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field

from .logging_utils import log_event


DEFAULT_DEV_RAW_TOKEN = "pbaa_agent_dev_local_001"
DEFAULT_DEV_TOKEN_HASH = hashlib.sha256(DEFAULT_DEV_RAW_TOKEN.encode("utf-8")).hexdigest()


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_tokens(raw_json: str | None, allow_dev_default: bool) -> dict[str, dict]:
    tokens: dict[str, dict] = {}
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                for token_hash, meta in parsed.items():
                    if isinstance(token_hash, str) and isinstance(meta, dict):
                        tokens[token_hash.lower()] = {
                            "agent_id": str(meta.get("agent_id", "")),
                            "tenant_id": str(meta.get("tenant_id", "org-default")),
                            "revoked": bool(meta.get("revoked", False)),
                        }
            else:
                log_event(
                    message="PBAA_AGENT_TOKENS_JSON must be a JSON object mapping token hash to metadata",
                    stage="config",
                    severity="WARNING",
                )
        except json.JSONDecodeError as exc:
            log_event(
                message="Malformed PBAA_AGENT_TOKENS_JSON; ignoring configured tokens",
                stage="config",
                severity="WARNING",
                error=str(exc),
            )
    if allow_dev_default and DEFAULT_DEV_TOKEN_HASH not in tokens:
        tokens[DEFAULT_DEV_TOKEN_HASH] = {
            "agent_id": "ext-001",
            "tenant_id": "org-default",
            "revoked": False,
        }
    return tokens


@dataclass(frozen=True)
class Settings:
    environment: str = "development"
    google_cloud_project: str = "local-dev"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"

    reputation_provider: str = "mock"  # mock | web_risk | safe_browsing_v5
    safe_browsing_api_key: str = ""
    web_risk_api_key: str = ""

    storage_backend: str = "memory"  # memory | gcp
    gcs_bucket_name: str = ""
    firestore_collection: str = "pbaa_state"
    telemetry_jsonl_path: str = ""

    initial_rules_version: str = "2026.12.28.1"

    allow_dev_default_token: bool = False
    agent_tokens: dict[str, dict] = field(default_factory=dict)

    max_payload_bytes: int = 1_048_576  # 1 MiB
    max_events_per_batch: int = 50
    rate_limit_per_min: int = 60
    demo_rate_limit_per_min: int = 30
    trusted_proxy_hops: int = 0

    graph_max_hops: int = 2
    graph_event_deadline_sec: float = 8.0
    reputation_timeout_sec: float = 2.0
    gemini_timeout_sec: float = 4.5
    gemini_max_output_tokens: int = 300
    patch_confidence_threshold: float = 0.85
    patch_min_quorum: int = 1

    brain_service_url: str = ""
    brain_api_key: str = ""
    brain_timeout_sec: float = 2.5

    def __post_init__(self) -> None:
        if self.environment.strip().lower() == "production" and self.allow_dev_default_token:
            raise ValueError(
                "ALLOW_DEV_DEFAULT_TOKEN=true is not permitted when ENVIRONMENT=production"
            )

    @classmethod
    def from_env(cls) -> "Settings":
        environment = os.getenv("ENVIRONMENT", "development").strip().lower()
        allow_dev = _parse_bool(os.getenv("ALLOW_DEV_DEFAULT_TOKEN"), default=False)
        if environment == "production" and allow_dev:
            raise ValueError(
                "ALLOW_DEV_DEFAULT_TOKEN=true is not permitted when ENVIRONMENT=production"
            )
        tokens = _parse_tokens(os.getenv("PBAA_AGENT_TOKENS_JSON"), allow_dev)
        return cls(
            environment=environment,
            google_cloud_project=os.getenv("GOOGLE_CLOUD_PROJECT", "local-dev"),
            gemini_api_key=os.getenv("GEMINI_API_KEY", ""),
            gemini_model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
            reputation_provider=os.getenv("REPUTATION_PROVIDER", "mock").strip().lower(),
            safe_browsing_api_key=os.getenv("SAFE_BROWSING_API_KEY", ""),
            web_risk_api_key=os.getenv("WEB_RISK_API_KEY", ""),
            storage_backend=os.getenv("STORAGE_BACKEND", "memory").strip().lower(),
            gcs_bucket_name=os.getenv("GCS_BUCKET_NAME", ""),
            firestore_collection=os.getenv("FIRESTORE_COLLECTION", "pbaa_state"),
            telemetry_jsonl_path=os.getenv("TELEMETRY_JSONL_PATH", ""),
            initial_rules_version=os.getenv("INITIAL_RULES_VERSION", "2026.12.28.1"),
            allow_dev_default_token=allow_dev,
            agent_tokens=tokens,
            graph_max_hops=min(int(os.getenv("GRAPH_MAX_HOPS", "2")), 2),
            graph_event_deadline_sec=float(os.getenv("GRAPH_EVENT_DEADLINE_SEC", "8.0")),
            reputation_timeout_sec=float(os.getenv("REPUTATION_TIMEOUT_SEC", "2.0")),
            gemini_timeout_sec=float(os.getenv("GEMINI_TIMEOUT_SEC", "4.5")),
            rate_limit_per_min=int(os.getenv("RATE_LIMIT_PER_MIN", "60")),
            demo_rate_limit_per_min=int(os.getenv("DEMO_RATE_LIMIT_PER_MIN", "30")),
            trusted_proxy_hops=max(0, int(os.getenv("TRUSTED_PROXY_HOPS", "0"))),
            patch_min_quorum=max(1, int(os.getenv("PATCH_MIN_QUORUM", "1"))),
            brain_service_url=os.getenv("BRAIN_SERVICE_URL", "").strip(),
            brain_api_key=os.getenv("BRAIN_API_KEY", "").strip(),
            brain_timeout_sec=float(os.getenv("BRAIN_TIMEOUT_SEC", "2.5")),
        )
