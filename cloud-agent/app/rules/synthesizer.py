"""Adaptive rule synthesizer turning high-confidence BLOCK verdicts into ruleDeltaPatch."""

from __future__ import annotations

from ..logging_utils import log_event
from ..schemas import EventVerdict, RuleDeltaPatch, SecurityEvent
from ..storage.memory import InMemoryStore
from .validator import is_protected_domain, is_valid_safe_domain, normalize_hostname, validate_regex_re2


class RuleSynthesizer:
    def __init__(self, store: InMemoryStore, confidence_threshold: float = 0.85) -> None:
        self.store = store
        self.confidence_threshold = confidence_threshold

    async def synthesize(
        self,
        *,
        client_rules_version: str,
        events: list[SecurityEvent],
        verdicts: list[EventVerdict],
        candidate_regex: list[dict] | None = None,
    ) -> tuple[str, RuleDeltaPatch | None]:
        """Emit a new patch on high-confidence BLOCK verdicts or return missed deltas."""
        verdict_by_id = {v.event_id: v for v in verdicts}
        existing_blocked = await self.store.get_known_blocked_hashes()

        new_hashes: list[str] = []
        new_domains: list[str] = []
        validated_regex: list[dict] = []

        for event in events:
            verdict = verdict_by_id.get(event.event_id)
            if not verdict or verdict.action != "BLOCK":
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

            if event.domain_hash not in existing_blocked and event.domain_hash not in new_hashes:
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
