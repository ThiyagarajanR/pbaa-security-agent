"""Async-safe local text-file persistence for the Level-2 Validation Brain."""

from __future__ import annotations

import asyncio
import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from app.schemas import BrainFinding, validate_allowlist_host

DECISIONS_FILENAME = "brain_decisions.jsonl"
BLOCKED_FILENAME = "brain_blocked.txt"
ALLOWED_FILENAME = "brain_allowed.txt"


def default_data_dir() -> Path:
    raw = os.getenv("BRAIN_DATA_DIR", "").strip()
    if raw:
        return Path(raw)
    return Path("local_data")


class BrainStore:
    """Persists sanitized decisions, blocked hosts, and allowlist overrides as local text files."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = (data_dir or default_data_dir()).resolve()
        self.decisions_path = self.data_dir / DECISIONS_FILENAME
        self.blocked_path = self.data_dir / BLOCKED_FILENAME
        self.allowed_path = self.data_dir / ALLOWED_FILENAME
        self._lock = asyncio.Lock()

        self._allowlist: set[str] = set()
        self._blocked_hosts: set[str] = set()
        self._verdict_counts: Counter[str] = Counter()
        self._category_counts: Counter[str] = Counter()
        self._decisions_logged: int = 0

        self._load_existing()

    def _ensure_dir(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def _load_existing(self) -> None:
        self._ensure_dir()

        if self.allowed_path.exists():
            for line in self.allowed_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                try:
                    self._allowlist.add(validate_allowlist_host(stripped))
                except ValueError:
                    continue

        if self.blocked_path.exists():
            for line in self.blocked_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                self._blocked_hosts.add(stripped.lower())

        if self.decisions_path.exists():
            for line in self.decisions_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                self._decisions_logged += 1
                action = str(record.get("action", "")).upper()
                if action in {"ALLOW", "FLAG", "BLOCK"}:
                    self._verdict_counts[action] += 1
                for cat in record.get("categories", []):
                    if isinstance(cat, str) and cat:
                        self._category_counts[cat] += 1

    def _write_allowlist_file(self) -> None:
        self._ensure_dir()
        lines = sorted(self._allowlist)
        content = "\n".join(lines) + ("\n" if lines else "")
        tmp = self.allowed_path.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(self.allowed_path)

    async def get_allowlist(self) -> list[str]:
        async with self._lock:
            return sorted(self._allowlist)

    async def get_allowlist_set(self) -> set[str]:
        async with self._lock:
            return set(self._allowlist)

    async def add_allowlist(self, host: str) -> list[str]:
        normalized = validate_allowlist_host(host)
        async with self._lock:
            if normalized not in self._allowlist:
                self._allowlist.add(normalized)
                await asyncio.to_thread(self._write_allowlist_file)
            return sorted(self._allowlist)

    async def remove_allowlist(self, host: str) -> bool:
        normalized = validate_allowlist_host(host)
        async with self._lock:
            if normalized not in self._allowlist:
                return False
            self._allowlist.remove(normalized)
            await asyncio.to_thread(self._write_allowlist_file)
            return True

    async def record_decision(
        self,
        *,
        event_id: str,
        tenant_id: str | None,
        sanitized_host: str,
        domain_hash: str,
        level1_action: str,
        action: str,
        confidence: float,
        escalated: bool,
        allowlisted_override: bool,
        findings: list[BrainFinding],
        latency_ms: int,
    ) -> None:
        categories = sorted({f.category for f in findings})
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "eventId": event_id,
            "tenantId": tenant_id or "default",
            "host": sanitized_host.strip().lower(),
            "domainHash": domain_hash,
            "level1Action": level1_action,
            "action": action,
            "confidence": confidence,
            "escalated": escalated,
            "allowlistedOverride": allowlisted_override,
            "categories": categories,
            "findingCount": len(findings),
            "latencyMs": latency_ms,
        }
        line = json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n"
        norm_host = sanitized_host.strip().lower().rstrip(".")

        async with self._lock:
            self._decisions_logged += 1
            self._verdict_counts[action] += 1
            for cat in categories:
                self._category_counts[cat] += 1

            def _append() -> None:
                self._ensure_dir()
                with self.decisions_path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                if action == "BLOCK" and norm_host and norm_host not in self._blocked_hosts:
                    self._blocked_hosts.add(norm_host)
                    with self.blocked_path.open("a", encoding="utf-8") as fh:
                        fh.write(norm_host + "\n")

            await asyncio.to_thread(_append)

    async def get_stats(self) -> dict:
        async with self._lock:
            return {
                "totalDecisions": self._decisions_logged,
                "byVerdict": {
                    "ALLOW": self._verdict_counts.get("ALLOW", 0),
                    "FLAG": self._verdict_counts.get("FLAG", 0),
                    "BLOCK": self._verdict_counts.get("BLOCK", 0),
                },
                "byCategory": dict(sorted(self._category_counts.items())),
                "allowlistCount": len(self._allowlist),
                "blockedHostsCount": len(self._blocked_hosts),
            }

    @property
    def decisions_logged(self) -> int:
        return self._decisions_logged

    @property
    def allowlist_count(self) -> int:
        return len(self._allowlist)
