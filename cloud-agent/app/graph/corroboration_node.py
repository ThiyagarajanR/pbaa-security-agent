"""Node 4 (Hop 2 only): Fleet telemetry & redirect-cluster corroboration."""

from __future__ import annotations

from ..schemas import SecurityEvent
from ..storage.base import TelemetryStore


class CorroborationNode:
    def __init__(self, store: TelemetryStore) -> None:
        self.store = store

    async def corroborate(self, event: SecurityEvent, *, tenant_id: str) -> dict:
        same_hash = await self.store.query_by_domain_hash(
            event.domain_hash, tenant_id=tenant_id, limit=20
        )
        same_origin = (
            await self.store.query_recent_cluster(
                event.origin_source, tenant_id=tenant_id, limit=20
            )
            if event.origin_source
            else []
        )
        prior_blocks = sum(1 for row in same_hash if row.get("verdict") == "BLOCK")
        distinct_agents = len({row.get("agent_id") for row in same_hash if row.get("agent_id")})
        origin_flags = sum(
            1 for row in same_origin if row.get("verdict") in {"BLOCK", "FLAG"}
        )
        return {
            "seen_domain_count": len(same_hash),
            "prior_blocks": prior_blocks,
            "distinct_agents": distinct_agents,
            "origin_flagged_count": origin_flags,
        }
