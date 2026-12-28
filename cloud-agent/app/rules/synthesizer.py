"""Adaptive rule synthesizer turning high-confidence BLOCK verdicts into ruleDeltaPatch."""

from __future__ import annotations

import asyncio
import hashlib

from ..logging_utils import log_event
from ..schemas import EventVerdict, RuleDeltaPatch, SecurityEvent
from ..storage.memory import InMemoryStore
from .validator import (
    PROTECTED_DOMAINS,
    is_protected_domain,
    is_valid_safe_domain,
    normalize_hostname,
    validate_regex_re2,
)

PROTECTED_DOMAIN_HASHES = frozenset(
    f"sha256:{hashlib.sha256(d.encode('utf-8')).hexdigest()}" for d in PROTECTED_DOMAINS
)


class RuleSynthesizer:
    def __init__(
        self,
        store: InMemoryStore,
        confidence_threshold: float = 0.85,
        min_quorum: int = 1,
    ) -> None:
        self.store = store
        self.confidence_threshold = confidence_threshold
        self.min_quorum = max(1, min_quorum)
        self._lock = asyncio.Lock()

    async def synthesize(
        self,
        *,
        client_rules_version: str,
        events: list[SecurityEvent],
        verdicts: list[EventVerdict],
        candidate_regex: list[dict] | None = None,
        tenant_id: str | None = None,
        agent_id: str | None = None,
    ) -> tuple[str, RuleDeltaPatch | None]:
        """Emit a new patch on high-confidence BLOCK verdicts or return missed deltas."""
        async with self._lock:
            existing_blocked = await self.store.get_known_blocked_hashes()

            new_hashes: list[str] = []
            new_domains: list[str] = []
            validated_regex: list[dict] = []

            for event, verdict in zip(events, verdicts):
                if verdict.action != "BLOCK":
                    continue
                if verdict.confidence < self.confidence_threshold:
                    continue

                host = normalize_hostname(event.sanitized_host)
                if host and is_protected_domain(host):
                    log_event(
                        message="Skipped patch generation for protected allowlist domain",
                        stage="rule_patch",
                        severity="WARNING",
                        event_id=event.event_id,
                        domain_hash=event.domain_hash,
                        reason="protected_domain",
                    )
                    continue

                if event.domain_hash in PROTECTED_DOMAIN_HASHES:
                    log_event(
                        message="Skipped patch generation for protected domain hash",
                        stage="rule_patch",
                        severity="WARNING",
                        event_id=event.event_id,
                        domain_hash=event.domain_hash,
                        reason="protected_domain_hash",
                    )
                    continue

                if host:
                    expected_hash = f"sha256:{hashlib.sha256(host.encode('utf-8')).hexdigest()}"
                    if event.domain_hash != expected_hash:
                        log_event(
                            message="Skipped patch generation due to mismatched domainHash and sanitizedHost",
                            stage="rule_patch",
                            severity="WARNING",
                            event_id=event.event_id,
                            domain_hash=event.domain_hash,
                            reason="domain_hash_mismatch",
                        )
                        continue

                if event.domain_hash in existing_blocked or event.domain_hash in new_hashes:
                    continue

                if self.min_quorum >= 2:
                    distinct_agents: set[str] = set()
                    if tenant_id:
                        records = await self.store.query_by_domain_hash(
                            event.domain_hash, tenant_id=tenant_id, limit=100
                        )
                        for rec in records:
                            if rec.get("verdict") == "BLOCK" and rec.get("agent_id"):
                                distinct_agents.add(str(rec["agent_id"]))
                    if agent_id:
                        distinct_agents.add(agent_id)
                    if len(distinct_agents) < self.min_quorum:
                        log_event(
                            message="Skipped patch generation pending multi-agent quorum",
                            stage="rule_patch",
                            severity="INFO",
                            event_id=event.event_id,
                            domain_hash=event.domain_hash,
                            distinct_agents=len(distinct_agents),
                            min_quorum=self.min_quorum,
                            reason="quorum_not_met",
                        )
                        continue

                new_hashes.append(event.domain_hash)
                if host and is_valid_safe_domain(host):
                    new_domains.append(host)

            for entry in candidate_regex or []:
                pattern = entry.get("pattern", "")
                ok, reason = validate_regex_re2(pattern)
                if ok:
                    validated_regex.append(entry)
                else:
                    log_event(
                        message="Rejected unsafe regex candidate",
                        stage="rule_patch",
                        severity="WARNING",
                        reason=reason,
                    )

            if new_hashes or new_domains or validated_regex:
                await self.store.commit_patch(
                    add_domain_hashes=new_hashes,
                    add_domains=new_domains,
                    add_regex=validated_regex,
                )
                current_version = await self.store.get_current_version()
                delta = await self.store.get_delta_since(client_rules_version)
                log_event(
                    message="Synthesized ruleDeltaPatch",
                    stage="rule_patch",
                    severity="NOTICE",
                    rule_set_version=current_version,
                    base_version=client_rules_version,
                    added_hashes=len(new_hashes),
                    added_domains=len(new_domains),
                    added_regex=len(validated_regex),
                )
                return current_version, delta

            current_version = await self.store.get_current_version()
            delta = await self.store.get_delta_since(client_rules_version)
            return current_version, delta
