"""Node 2: Pluggable Reputation Client (Web Risk, Safe Browsing v5, or local mock)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import httpx

from ..config import Settings
from ..rules.validator import normalize_hostname
from ..schemas import SecurityEvent

# Deterministic test/mock phishing hosts & hashes for offline CI and demos
MOCK_MALICIOUS_HOSTS = frozenset(
    {
        "secure-examplebank-login.test",
        "paypal-security-verify.test",
        "login-update-account.zip",
        "evil-canary-exfil.test",
    }
)
MOCK_MALICIOUS_HASHES = frozenset(
    f"sha256:{hashlib.sha256(h.encode('utf-8')).hexdigest()}" for h in MOCK_MALICIOUS_HOSTS
)
MOCK_MALICIOUS_PREFIXES = frozenset(
    hashlib.sha256(f"{h}/".encode("utf-8")).hexdigest()[:8] for h in MOCK_MALICIOUS_HOSTS
)


@dataclass(frozen=True)
class ReputationResult:
    status: str  # MALICIOUS | CLEAN | UNKNOWN
    source: str
    detail: str = ""


class ReputationNode:
    def __init__(self, settings: Settings) -> None:
        self.provider = settings.reputation_provider
        self.timeout_sec = settings.reputation_timeout_sec
        self.web_risk_api_key = settings.web_risk_api_key
        self.safe_browsing_api_key = settings.safe_browsing_api_key

    async def lookup(self, event: SecurityEvent) -> ReputationResult:
        host = normalize_hostname(event.sanitized_host)
        if self.provider == "web_risk" and self.web_risk_api_key and host:
            return await self._lookup_web_risk(host)
        if (
            self.provider == "safe_browsing_v5"
            and self.safe_browsing_api_key
            and event.sb_hash_prefixes
        ):
            return await self._lookup_safe_browsing_v5(event.sb_hash_prefixes)
        return self._lookup_mock(event, host)

    def _lookup_mock(self, event: SecurityEvent, host: str) -> ReputationResult:
        if event.domain_hash in MOCK_MALICIOUS_HASHES or host in MOCK_MALICIOUS_HOSTS:
            return ReputationResult(
                status="MALICIOUS",
                source="mock_feed",
                detail="Matched known synthetic phishing feed.",
            )
        for prefix in event.sb_hash_prefixes:
            if prefix.lower() in MOCK_MALICIOUS_PREFIXES:
                return ReputationResult(
                    status="MALICIOUS",
                    source="mock_feed",
                    detail="Matched 4-byte Safe Browsing prefix in synthetic feed.",
                )
        return ReputationResult(
            status="UNKNOWN",
            source="mock_feed",
            detail="No match in local mock threat feed.",
        )

    async def _lookup_web_risk(self, host: str) -> ReputationResult:
        url = "https://webrisk.googleapis.com/v1/uris:search"
        params = {
            "key": self.web_risk_api_key,
            "uri": f"https://{host}/",
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout_sec) as client:
                resp = await client.get(url, params=params)
                if resp.status_code != 200:
                    return ReputationResult(
                        status="UNKNOWN",
                        source="web_risk",
                        detail=f"HTTP {resp.status_code} (degraded gracefully).",
                    )
                data = resp.json()
                threat = data.get("threat")
                if threat:
                    types = ",".join(threat.get("threatTypes", []))
                    return ReputationResult(
                        status="MALICIOUS",
                        source="web_risk",
                        detail=f"Web Risk threat match: {types}",
                    )
                return ReputationResult(status="CLEAN", source="web_risk", detail="No threat match.")
        except Exception as exc:
            return ReputationResult(
                status="UNKNOWN",
                source="web_risk",
                detail=f"Lookup degraded ({type(exc).__name__}).",
            )

    async def _lookup_safe_browsing_v5(self, prefixes: list[str]) -> ReputationResult:
        url = "https://safebrowsing.googleapis.com/v5/hashes:search"
        # Safe Browsing v5 expects base64url 4-byte prefixes; pass hex if caller already encodes.
        params = [("key", self.safe_browsing_api_key)]
        for p in prefixes[:8]:
            params.append(("hashPrefixes", p))
        try:
            async with httpx.AsyncClient(timeout=self.timeout_sec) as client:
                resp = await client.get(url, params=params)
                if resp.status_code != 200:
                    return ReputationResult(
                        status="UNKNOWN",
                        source="safe_browsing_v5",
                        detail=f"HTTP {resp.status_code} (degraded gracefully).",
                    )
                data = resp.json()
                full_hashes = data.get("fullHashes", [])
                if full_hashes:
                    return ReputationResult(
                        status="MALICIOUS",
                        source="safe_browsing_v5",
                        detail=f"Matched {len(full_hashes)} full hash entries.",
                    )
                return ReputationResult(
                    status="CLEAN", source="safe_browsing_v5", detail="No hash match."
                )
        except Exception as exc:
            return ReputationResult(
                status="UNKNOWN",
                source="safe_browsing_v5",
                detail=f"Lookup degraded ({type(exc).__name__}).",
            )
