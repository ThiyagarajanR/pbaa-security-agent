"""Node 2: Pluggable Reputation Client (Web Risk, Safe Browsing v5, or local mock)."""

from __future__ import annotations

import base64
import hashlib
import time
from collections import OrderedDict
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
    def __init__(
        self,
        settings: Settings,
        *,
        cache_ttl_sec: float = 300.0,
        cache_max_entries: int = 2048,
    ) -> None:
        self.provider = settings.reputation_provider
        self.timeout_sec = settings.reputation_timeout_sec
        self.web_risk_api_key = settings.web_risk_api_key
        self.safe_browsing_api_key = settings.safe_browsing_api_key
        self.cache_ttl_sec = cache_ttl_sec
        self.cache_max_entries = cache_max_entries
        self._client: httpx.AsyncClient | None = None
        self._cache: OrderedDict[str, tuple[float, ReputationResult]] = OrderedDict()

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self.timeout_sec)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    def _cache_get(self, key: str) -> ReputationResult | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        expires_at, result = entry
        if time.monotonic() >= expires_at:
            self._cache.pop(key, None)
            return None
        self._cache.move_to_end(key)
        return result

    def _cache_set(self, key: str, result: ReputationResult) -> None:
        # Cache only definitive CLEAN / MALICIOUS verdicts, never transient UNKNOWN errors.
        if result.status not in {"CLEAN", "MALICIOUS"}:
            return
        expires_at = time.monotonic() + self.cache_ttl_sec
        self._cache[key] = (expires_at, result)
        self._cache.move_to_end(key)
        while len(self._cache) > self.cache_max_entries:
            self._cache.popitem(last=False)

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
        cache_key = f"wr:{host}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached
        url = "https://webrisk.googleapis.com/v1/uris:search"
        params = {
            "key": self.web_risk_api_key,
            "uri": f"https://{host}/",
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
        }
        try:
            client = self._get_client()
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
                result = ReputationResult(
                    status="MALICIOUS",
                    source="web_risk",
                    detail=f"Web Risk threat match: {types}",
                )
            else:
                result = ReputationResult(
                    status="CLEAN", source="web_risk", detail="No threat match."
                )
            self._cache_set(cache_key, result)
            return result
        except Exception as exc:
            return ReputationResult(
                status="UNKNOWN",
                source="web_risk",
                detail=f"Lookup degraded ({type(exc).__name__}).",
            )

    @staticmethod
    def _to_base64url_prefix(prefix: str) -> str:
        """Convert 8-char hex Safe Browsing v5 prefixes to unpadded base64url."""
        cleaned = (prefix or "").strip()
        if len(cleaned) == 8 and all(ch in "0123456789abcdefABCDEF" for ch in cleaned):
            return base64.urlsafe_b64encode(bytes.fromhex(cleaned)).decode("ascii").rstrip("=")
        return cleaned

    async def _lookup_safe_browsing_v5(self, prefixes: list[str]) -> ReputationResult:
        normalized_prefixes = [self._to_base64url_prefix(p) for p in prefixes[:8]]
        cache_key = f"sb5:{','.join(sorted(normalized_prefixes))}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached
        url = "https://safebrowsing.googleapis.com/v5/hashes:search"
        params = [("key", self.safe_browsing_api_key)]
        for p in normalized_prefixes:
            params.append(("hashPrefixes", p))
        try:
            client = self._get_client()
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
                result = ReputationResult(
                    status="MALICIOUS",
                    source="safe_browsing_v5",
                    detail=f"Matched {len(full_hashes)} full hash entries.",
                )
            else:
                result = ReputationResult(
                    status="CLEAN", source="safe_browsing_v5", detail="No hash match."
                )
            self._cache_set(cache_key, result)
            return result
        except Exception as exc:
            return ReputationResult(
                status="UNKNOWN",
                source="safe_browsing_v5",
                detail=f"Lookup degraded ({type(exc).__name__}).",
            )
