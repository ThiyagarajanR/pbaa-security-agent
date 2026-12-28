"""Zero-config in-memory + optional JSONL persistence store for dev, CI, and fallback."""

from __future__ import annotations

import asyncio
import json
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from ..schemas import RuleDeltaPatch, RuleRegexEntry, SecurityEvent


def parse_version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for chunk in version.split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def bump_version(current: str) -> str:
    """Monotonic YYYY.MM.DD.<seq> version increment."""
    today_prefix = datetime.now(timezone.utc).strftime("%Y.%m.%d")
    parts = current.split(".")
    if len(parts) == 4 and ".".join(parts[:3]) == today_prefix:
        try:
            seq = int(parts[3]) + 1
        except ValueError:
            seq = 1
        return f"{today_prefix}.{seq}"
    if len(parts) == 4:
        try:
            seq = int(parts[3]) + 1
            prefix = ".".join(parts[:3])
            if parse_version_tuple(today_prefix + ".0") <= parse_version_tuple(current):
                return f"{prefix}.{seq}"
        except ValueError:
            pass
    return f"{today_prefix}.1"


def _normalize_origin_key(origin_source: str) -> str:
    """Strip query string and fragment so ?r=1 cannot evade cluster correlation."""
    cleaned = (origin_source or "").strip().lower()
    if not cleaned:
        return ""
    return cleaned.split("?", 1)[0].split("#", 1)[0].rstrip("/")


class InMemoryStore:
    """Thread/async-safe in-memory TelemetryStore + RulePatchStore."""

    def __init__(
        self,
        initial_version: str = "2026.12.28.1",
        jsonl_path: str = "",
        max_events: int = 2000,
        max_patches: int = 500,
    ) -> None:
        self._lock = asyncio.Lock()
        self._events: deque[dict] = deque(maxlen=max_events)
        self._current_version = initial_version
        self._patches: deque[RuleDeltaPatch] = deque(maxlen=max_patches)
        self._jsonl_path = Path(jsonl_path) if jsonl_path else None

    async def record_event(
        self, agent_id: str, tenant_id: str, event: SecurityEvent, verdict: str
    ) -> None:
        record = {
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "event_id": event.event_id,
            "parent_event_id": event.parent_event_id,
            "origin_type": event.origin_type,
            "origin_source": event.origin_source,
            "domain_hash": event.domain_hash,
            "threat_category": event.threat_category,
            "has_canary": event.has_canary,
            "verdict": verdict,
            "timestamp": event.timestamp,
        }
        async with self._lock:
            self._events.append(record)
            if self._jsonl_path:
                self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self._jsonl_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(record, separators=(",", ":")) + "\n")

    async def query_by_domain_hash(
        self, domain_hash: str, *, tenant_id: str, limit: int = 20
    ) -> list[dict]:
        async with self._lock:
            matches = [
                e
                for e in self._events
                if e["tenant_id"] == tenant_id and e["domain_hash"] == domain_hash
            ]
            return matches[-limit:]

    async def query_recent_cluster(
        self, origin_source: str, *, tenant_id: str, limit: int = 20
    ) -> list[dict]:
        target_key = _normalize_origin_key(origin_source)
        if not target_key:
            return []
        async with self._lock:
            matches = [
                e
                for e in self._events
                if e["tenant_id"] == tenant_id
                and _normalize_origin_key(e.get("origin_source", "")) == target_key
            ]
            return matches[-limit:]

    async def get_current_version(self) -> str:
        async with self._lock:
            return self._current_version

    async def get_delta_since(self, client_version: str) -> RuleDeltaPatch | None:
        client_t = parse_version_tuple(client_version)
        async with self._lock:
            newer = [
                p for p in self._patches if parse_version_tuple(p.new_version) > client_t
            ]
            if not newer:
                return None

            hashes: list[str] = []
            domains: list[str] = []
            regexes: list[RuleRegexEntry] = []
            removed: list[str] = []
            seen_hashes: set[str] = set()
            seen_domains: set[str] = set()
            seen_regex_ids: set[str] = set()
            seen_removed: set[str] = set()

            for p in newer:
                for h in p.add_domain_hashes:
                    if h not in seen_hashes:
                        seen_hashes.add(h)
                        hashes.append(h)
                for d in p.add_domains:
                    if d not in seen_domains:
                        seen_domains.add(d)
                        domains.append(d)
                for r in p.add_regex:
                    if r.rule_id not in seen_regex_ids:
                        seen_regex_ids.add(r.rule_id)
                        regexes.append(r)
                for rid in p.remove_rule_ids:
                    if rid not in seen_removed:
                        seen_removed.add(rid)
                        removed.append(rid)

            return RuleDeltaPatch(
                patch_id=f"patch-{self._current_version}",
                base_version=client_version,
                new_version=self._current_version,
                add_domain_hashes=hashes,
                add_domains=domains,
                add_regex=regexes,
                remove_rule_ids=removed,
            )

    async def commit_patch(
        self,
        *,
        add_domain_hashes: list[str],
        add_domains: list[str],
        add_regex: list[dict],
        remove_rule_ids: list[str] | None = None,
    ) -> RuleDeltaPatch:
        async with self._lock:
            base = self._current_version
            new_ver = bump_version(base)
            regex_entries = [RuleRegexEntry(**r) for r in add_regex]
            patch = RuleDeltaPatch(
                patch_id=f"patch-{new_ver}",
                base_version=base,
                new_version=new_ver,
                add_domain_hashes=list(dict.fromkeys(add_domain_hashes)),
                add_domains=list(dict.fromkeys(add_domains)),
                add_regex=regex_entries,
                remove_rule_ids=list(dict.fromkeys(remove_rule_ids or [])),
            )
            self._current_version = new_ver
            self._patches.append(patch)
            return patch

    async def get_known_blocked_hashes(self) -> set[str]:
        async with self._lock:
            blocked: set[str] = set()
            for p in self._patches:
                blocked.update(p.add_domain_hashes)
            return blocked

    async def reset(self, initial_version: str = "2026.12.28.1") -> None:
        async with self._lock:
            self._events.clear()
            self._patches.clear()
            self._current_version = initial_version
