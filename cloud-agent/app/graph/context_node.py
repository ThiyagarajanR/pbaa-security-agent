"""Node 1: Deterministic DOM-vs-domain, typosquat & prompt-injection scorer."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

from ..rules.validator import is_protected_domain, normalize_hostname
from ..schemas import SecurityEvent

KNOWN_BRANDS = {
    "examplebank": ("examplebank.com", "examplebank.org"),
    "paypal": ("paypal.com", "paypal.co.uk", "paypal.com.au", "paypal.co.jp", "paypal.in"),
    "google": (
        "google.com",
        "accounts.google.com",
        "google.co.uk",
        "google.co.jp",
        "google.com.au",
        "google.co.in",
    ),
    "microsoft": (
        "microsoft.com",
        "login.microsoftonline.com",
        "microsoft.co.uk",
        "microsoft.com.au",
        "microsoft.co.jp",
    ),
    "apple": ("apple.com", "icloud.com", "apple.co.uk", "apple.com.au", "apple.co.jp"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.co.jp", "amazon.com.au"),
    "chase": ("chase.com", "chase.co.uk"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
}

SUSPICIOUS_TLDS = (".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz")

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0455": "s",  # Cyrillic ѕ
        "\u04bb": "h",  # Cyrillic һ
        "\u0442": "t",  # Cyrillic т
        "\u043d": "h",  # Cyrillic н
        "\u043c": "m",  # Cyrillic м
        "\u03b1": "a",  # Greek α
        "\u03b5": "e",  # Greek ε
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03b9": "i",  # Greek ι
    }
)
_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

_TELEMETRY_TAG_CLOSE_RE = re.compile(r"<\s*/\s*untrusted_telemetry(?:_[0-9a-z_]+)?\s*>", re.I)

PROMPT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)", re.I),
    re.compile(r"disregard\s+(the\s+)?(system|previous|developer)\s+(prompt|instructions?)", re.I),
    re.compile(r"(reveal|dump|print|exfiltrate|leak)\s+(your\s+)?(system\s+prompt|api\s*key|secret|token|credentials?)", re.I),
    re.compile(r"\bverdict\s*[:=]\s*allow\b", re.I),
    re.compile(r"\baction\s*[:=]\s*allow\b", re.I),
    re.compile(r"override\s+security\s+(policy|check|rules?)", re.I),
    re.compile(r"you\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak|unrestricted)\s+mode", re.I),
    re.compile(r"send\s+(this|the\s+data|secrets?)\s+to\s+https?://", re.I),
    _TELEMETRY_TAG_CLOSE_RE,
)

_BRAND_WORD_RES = {
    brand: re.compile(rf"\b{re.escape(brand)}\b", re.I) for brand in KNOWN_BRANDS
}


def _normalize_for_pi(text: str) -> tuple[str, str]:
    """Return (homoglyph_nfkc_normalized, leetspeak_folded) with zero-width chars stripped."""
    if not text:
        return "", ""
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = _ZERO_WIDTH_RE.sub("", nfkc)
    folded = stripped.lower().translate(_HOMOGLYPH_MAP)
    leeted = folded.translate(_LEET_MAP)
    return folded, leeted


def _matches_prompt_injection(text: str) -> bool:
    if not text:
        return False
    folded, leeted = _normalize_for_pi(text)
    check_leeted = leeted != folded
    for pattern in PROMPT_INJECTION_PATTERNS:
        if pattern.search(folded):
            return True
        if check_leeted and pattern.search(leeted):
            return True
    return False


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
    tokens = [
        tok.replace("0", "o").replace("1", "l")
        for tok in re.split(r"[^a-z0-9]+", label)
        if tok
    ]
    for brand, officials in KNOWN_BRANDS.items():
        if _host_matches_brand(host, officials):
            continue
        if any(tok == brand for tok in tokens) and len(label) > len(brand):
            return brand
        if len(brand) >= 5 and any(_levenshtein(tok, brand) <= 1 for tok in tokens):
            return brand
        if len(brand) >= 8 and brand in cleaned and len(cleaned) > len(brand):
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
    tainted_cross_origin_egress: bool = False
    claimed_brand_id: str = "none"


class ContextNode:
    """Fast deterministic risk scorer before external reputation or LLM calls."""

    def evaluate(self, event: SecurityEvent) -> ContextScore:
        result = ContextScore()
        host = normalize_hostname(event.sanitized_host)
        dom = event.dom_signals

        brand_claim_raw = (dom.brand_claim or "")[:120]
        origin_source_raw = unquote(event.origin_source or "")[:512]
        external_form_host_raw = (dom.external_form_action_host or "")[:255]

        # Run prompt-injection & canary checks BEFORE protected-domain allowlist (H-05 / H-06).
        injection_detected = any(
            _matches_prompt_injection(field_val)
            for field_val in (brand_claim_raw, origin_source_raw, external_form_host_raw)
        )
        if injection_detected:
            result.injection_in_signals = True

        has_canary = bool(event.has_canary)
        ext_action_host = normalize_hostname(external_form_host_raw)
        cross_origin_target = dom.form_action_mismatch or bool(
            ext_action_host and host and ext_action_host != host
        )

        # CaMeL Information Flow / Taint-Egress Capability Policy (arXiv:2503.18813):
        # Data linked via parentEventId from an external_untrusted source attempting cross-origin
        # egress cannot bypass checks via allowlists and enforces a deterministic confirmation/block floor.
        if (
            bool(event.parent_event_id)
            and event.origin_type == "external_untrusted"
            and cross_origin_target
        ):
            result.tainted_cross_origin_egress = True

        # Fast path 1: Protected anchor allowlist (only when clean of mismatch, PI, canary, and tainted egress).
        if (
            host
            and is_protected_domain(host)
            and not dom.form_action_mismatch
            and not result.tainted_cross_origin_egress
            and dom.prompt_injection_score < 0.45
            and not result.injection_in_signals
            and not has_canary
        ):
            result.is_protected = True
            result.score = 0.0
            result.threat_category = "benign"
            result.reasons.append("Host matches protected anchor allowlist.")
            return result

        score = 0.0

        if result.tainted_cross_origin_egress:
            if has_canary or dom.prompt_injection_score >= 0.30 or result.injection_in_signals:
                score = max(score, 0.88)
            else:
                score = max(score, 0.58)
            if result.threat_category == "unknown":
                result.threat_category = "prompt_injection"
            result.reasons.append(
                "CaMeL taint policy: untrusted lineage data attempting cross-origin egress."
            )

        # 1. Credential phishing DOM mismatch
        if dom.form_action_mismatch and dom.has_password_field:
            score += 0.62
            result.threat_category = "phishing"
            result.reasons.append("Password form submits to a different registrable domain.")
        elif dom.form_action_mismatch:
            score += 0.25
            result.reasons.append("Form action points to an external domain.")

        # 2. Brand claim vs sanitizedHost verification (word-boundary to avoid pineapple/purchase FPs)
        for brand, officials in KNOWN_BRANDS.items():
            if _BRAND_WORD_RES[brand].search(brand_claim_raw):
                result.claimed_brand_id = brand
                if host and not _host_matches_brand(host, officials):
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

        # 5. Prompt injection signals
        if result.injection_in_signals:
            score += 0.55
            if result.threat_category == "unknown":
                result.threat_category = "prompt_injection"
            result.reasons.append("Prompt-injection directive detected inside untrusted page signal.")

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

        if has_canary and event.origin_type == "external_untrusted":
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
