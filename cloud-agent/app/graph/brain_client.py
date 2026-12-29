"""Optional fail-open HTTP client for Level-2 brain-service (/validate)."""

from __future__ import annotations

import httpx

from ..config import Settings
from ..logging_utils import log_event
from ..schemas import EventVerdict, SecurityEvent
from .context_node import ContextScore


class BrainClient:
    """Pooled async client bridging Level-1 cloud-agent verdicts to Level-2 brain-service."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = (settings.brain_service_url or "").strip().rstrip("/")
        self._api_key = (settings.brain_api_key or "").strip()
        self._timeout_sec = settings.brain_timeout_sec
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    @property
    def enabled(self) -> bool:
        return bool(self._base_url)

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            # Avoid routing local/internal brain-service traffic through HTTP_PROXY.
            is_local = any(
                self._base_url.startswith(prefix)
                for prefix in ("http://127.0.0.1", "http://localhost", "http://[::1]", "http://brain-service")
            )
            self._client = httpx.AsyncClient(
                timeout=self._timeout_sec,
                transport=self._transport,
                trust_env=not is_local,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def validate(
        self,
        event: SecurityEvent,
        context: ContextScore,
        level1_verdict: EventVerdict,
        *,
        tenant_id: str,
    ) -> dict | None:
        """Send a canonical /validate request to brain-service; strictly fail-open."""
        if not self.enabled:
            return None

        url = f"{self._base_url}/validate"
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["X-Brain-Key"] = self._api_key

        payload = {
            "eventId": event.event_id,
            "parentEventId": event.parent_event_id,
            "tenantId": tenant_id,
            "originType": event.origin_type,
            "originSource": event.origin_source,
            "sanitizedHost": event.sanitized_host,
            "domainHash": event.domain_hash,
            "hasCanary": event.has_canary,
            "domSignals": event.dom_signals.model_dump(by_alias=True),
            "level1Action": level1_verdict.action,
            "level1Confidence": level1_verdict.confidence,
            "level1Score": context.score,
            "level1Reason": level1_verdict.reason,
        }

        try:
            client = self._get_client()
            resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code != 200:
                log_event(
                    message="Brain Level-2 returned non-200 status; failing open",
                    stage="brain_validate",
                    severity="WARNING",
                    event_id=event.event_id,
                    tenant_id=tenant_id,
                    status_code=resp.status_code,
                )
                return None
            data = resp.json()
            if not isinstance(data, dict):
                log_event(
                    message="Brain Level-2 returned non-object JSON; failing open",
                    stage="brain_validate",
                    severity="WARNING",
                    event_id=event.event_id,
                    tenant_id=tenant_id,
                )
                return None
            return data
        except Exception as exc:
            log_event(
                message="Brain Level-2 validation unavailable; failing open",
                stage="brain_validate",
                severity="WARNING",
                event_id=event.event_id,
                tenant_id=tenant_id,
                error=type(exc).__name__,
            )
            return None
