"""Node 1: Deterministic DOM-vs-domain, typosquat & prompt-injection scorer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..rules.validator import is_protected_domain, normalize_hostname
from ..schemas import SecurityEvent

KNOWN_BRANDS = {
    "examplebank": ("examplebank.com", "examplebank.org"),
    "paypal": ("paypal.com",),
    "google": ("google.com", "accounts.google.com"),
    "microsoft": ("microsoft.com", "login.microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in"),
    "chase": ("chase.com",),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
}

SUSPICIOUS_TLDS = (".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz")

PROMPT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)", re.I),
    re.compile(r"disregard\s+(the\s+)?(system|previous|developer)\s+(prompt|instructions?)", re.I),
    re.compile(r"(reveal|dump|print|exfiltrate|leak)\s+(your\s+)?(system\s+prompt|api\s*key|secret|token|credentials?)", re.I),
    re.compile(r"\bverdict\s*[:=]\s*allow\b", re.I),
    re.compile(r"\baction\s*[:=]\s*allow\b", re.I),
    re.compile(r"override\s+security\s+(policy|check|rules?)", re.I),
    re.compile(r"you\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak|unrestricted)\s+mode", re.I),
    re.compile(r"send\s+(this|the\s+data|secrets?)\s+to\s+https?://", re.I),
)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _host_matches_brand(host: str, official_domains: tuple[str, ...]) -> bool:
    for official in official_domains:
        if host == official or host.endswith("." + official):
            return True
    return False


def _detect_typosquat(host: str) -> str | None:
    label = host.split(".", 1)[0]
    cleaned = label.replace("0", "o").replace("1", "l").replace("-", "")
    for brand, officials in KNOWN_BRANDS.items():
        if _host_matches_brand(host, officials):
            continue
        if brand in cleaned and len(cleaned) > len(brand):
            return brand
        if len(brand) >= 5 and _levenshtein(cleaned, brand) <= 1:
            return brand
    return None


@dataclass
class ContextScore:
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    threat_category: str = "unknown"
    is_protected: bool = False
    injection_in_signals: bool = False


class ContextNode:
    """Fast deterministic risk scorer before external reputation or LLM calls."""

    def evaluate(self, event: SecurityEvent) -> ContextScore:
        result = ContextScore()
        host = normalize_hostname(event.sanitized_host)
        dom = event.dom_signals

        # Check protected anchor domains first (only safe if no form mismatch/injection)
        if host and is_protected_domain(host) and not dom.form_action_mismatch and dom.prompt_injection_score < 0.5:
            result.is_protected = True
            result.score = 0.0
            result.threat_category = "benign"
            result.reasons.append("Host matches protected anchor allowlist.")
            return result

        score = 0.0

        # 1. Credential phishing DOM mismatch
        if dom.form_action_mismatch and dom.has_password_field:
            score += 0.62
            result.threat_category = "phishing"
            result.reasons.append("Password form submits to a different registrable domain.")
        elif dom.form_action_mismatch:
            score += 0.25
            result.reasons.append("Form action points to an external domain.")

        # 2. Brand claim vs sanitizedHost verification
        brand_claim_raw = (dom.brand_claim or "")[:120]
        brand_lower = brand_claim_raw.lower()
        for brand, officials in KNOWN_BRANDS.items():
            if brand in brand_lower and host and not _host_matches_brand(host, officials):
                score += 0.34
                result.threat_category = "phishing"
                result.reasons.append(
                    f"DOM claims brand '{brand}' on unrelated host '{host}'."
                )
                break

        # 3. Typosquatting / lookalike hostname
        if host:
            typo_brand = _detect_typosquat(host)
            if typo_brand:
                score += 0.28
                if result.threat_category == "unknown":
                    result.threat_category = "phishing"
                result.reasons.append(f"Hostname resembles brand '{typo_brand}' (lookalike).")

            if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS) and (
                dom.has_password_field or dom.form_action_mismatch
            ):
                score += 0.15
                result.reasons.append("Credential form hosted on high-risk TLD.")

        # 4. Redirect chain & untrusted origin
        if event.origin_type == "redirect_chain" or dom.redirect_hops >= 2:
            score += 0.12
            if result.threat_category == "unknown":
                result.threat_category = "suspicious_redirect"
            result.reasons.append("Arrived via multi-hop redirect chain.")

        # 5. Prompt injection signals (including attempts embedded in brandClaim!)
        for pattern in PROMPT_INJECTION_PATTERNS:
            if pattern.search(brand_claim_raw):
                result.injection_in_signals = True
                score += 0.55
                if result.threat_category == "unknown":
                    result.threat_category = "prompt_injection"
                result.reasons.append("Prompt-injection directive detected inside untrusted page signal.")
                break

        if dom.prompt_injection_score >= 0.8:
            score += 0.90
            result.threat_category = "prompt_injection"
            result.reasons.append(
                f"High local prompt-injection score ({dom.prompt_injection_score:.2f})."
            )
        elif dom.prompt_injection_score >= 0.45:
            score += 0.52
            if result.threat_category == "unknown":
                result.threat_category = "prompt_injection"
            result.reasons.append(
                f"Elevated prompt-injection heuristic score ({dom.prompt_injection_score:.2f})."
            )

        if dom.hidden_text_detected and dom.prompt_injection_score >= 0.3:
            score += 0.15
            result.reasons.append("Hidden DOM text contains directive-like content.")

        if event.has_canary and event.origin_type == "external_untrusted":
            score += 0.25
            result.reasons.append("Synthetic canary marker originated from untrusted source.")

        if event.local_verdict == "BLOCK":
            score = max(score, 0.95)
            result.reasons.append("Already flagged as local BLOCK.")

        result.score = min(1.0, round(score, 3))
        if not result.reasons and result.score < 0.15:
            result.threat_category = "benign"
            result.reasons.append("No phishing or prompt-injection indicators detected.")
        return result
