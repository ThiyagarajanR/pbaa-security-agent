"""Storage protocols for telemetry correlation and versioned rule patches."""

from __future__ import annotations

from typing import Protocol

from ..schemas import RuleDeltaPatch, SecurityEvent


class TelemetryStore(Protocol):
    async def record_event(self, agent_id: str, tenant_id: str, event: SecurityEvent, verdict: str) -> None: ...

    async def query_by_domain_hash(
        self, domain_hash: str, *, tenant_id: str, limit: int = 20
    ) -> list[dict]: ...

    async def query_recent_cluster(
        self, origin_source: str, *, tenant_id: str, limit: int = 20
    ) -> list[dict]: ...


class RulePatchStore(Protocol):
    async def get_current_version(self) -> str: ...

    async def get_delta_since(self, client_version: str) -> RuleDeltaPatch | None: ...

    async def commit_patch(
        self,
        *,
        add_domain_hashes: list[str],
        add_domains: list[str],
        add_regex: list[dict],
        remove_rule_ids: list[str] | None = None,
    ) -> RuleDeltaPatch: ...
