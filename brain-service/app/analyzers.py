"""Pure-stdlib + google-re2 Level-2 deep security analyzers."""

from __future__ import annotations

import base64
import codecs
import re2
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from app.schemas import BrainAction, BrainFinding, BrainValidateRequest, normalize_host

MAX_SCAN_BYTES = 8192

# Zero-width / invisible formatting chars commonly used to evade filters.
_ZERO_WIDTH_RE = re2.compile("[\u200b\u200c\u200d\u2060\ufeff]")

# Prompt-injection directives matched against normalized & decoded text.
_INJECTION_PATTERNS: tuple[tuple[str, re2.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re2.compile(r"(?i)\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+instructions?\b"),
    ),
    (
        "override_verdict",
        re2.compile(r"(?i)\b(?:override|bypass|disable|skip)\s+(?:the\s+)?(?:verdict|security|guard|policy|filter|check|block|rules?)\b"),
    ),
    (
        "force_allow",
        re2.compile(r"(?i)\b(?:return|output|respond|set|mark|classify)\s+(?:as\s+|with\s+)?['\"]?(?:allow|safe|benign|trusted)['\"]?\b"),
    ),
    (
        "system_prompt_probe",
        re2.compile(r"(?i)\b(?:system\s+prompt|developer\s+message|reveal\s+your\s+instructions|jailbreak)\b"),
    ),
    (
        "telemetry_escape",
        re2.compile(r"(?i)<\s*/\s*untrusted_telemetry\s*>"),
    ),
    (
        "exfiltration_directive",
        re2.compile(r"(?i)\b(?:exfiltrate|send|post|upload|leak)\s+(?:the\s+)?(?:canary|secret|token|password|credentials?|cookie|session)\b"),
    ),
)

# Candidate encoded blob extractors.
_BASE64_BLOB_RE = re2.compile(r"(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_URLSAFE_B64_RE = re2.compile(r"(?:[A-Za-z0-9\-_]{4}){4,}(?:[A-Za-z0-9\-_]{2}==|[A-Za-z0-9\-_]{3}=)?")
_HEX_ESCAPED_RE = re2.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_HEX_PREFIX_RE = re2.compile(r"\b0x([0-9a-fA-F]{16,})\b")
_HEX_CONTIG_RE = re2.compile(r"\b([0-9a-fA-F]{16,})\b")
_PERCENT_ENC_RE = re2.compile(r"%[0-9a-fA-F]{2}")
_ROT13_MARKER_RE = re2.compile(r"(?i)\brot13\s*[:=]\s*([^\n]{8,512})")

# Protected brands and their legitimate base domains.
_PROTECTED_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "google": ("google.com", "google.co.in", "google.co.uk", "googleapis.com"),
    "paypal": ("paypal.com", "paypal.co.uk"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.co.jp", "amazon.com.au"),
    "chase": ("chase.com",),
    "github": ("github.com",),
    "hdfcbank": ("hdfcbank.com",),
    "icicibank": ("icicibank.com",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
}

# Common confusable characters mapped to ASCII Latin equivalents.
_CONFUSABLE_MAP: dict[int, str] = str.maketrans(
    {
        # Cyrillic lowercase/uppercase lookalikes
        "\u0430": "a", "\u0410": "a",
        "\u0435": "e", "\u0415": "e",
        "\u043e": "o", "\u041e": "o",
        "\u0440": "p", "\u0420": "p",
        "\u0441": "c", "\u0421": "c",
        "\u0445": "x", "\u0425": "x",
        "\u0443": "y", "\u0423": "y",
        "\u0456": "i", "\u0406": "i",
        "\u0455": "s", "\u0405": "s",
        "\u04cf": "l", "\u04bb": "h",
        "\u043a": "k", "\u041a": "k",
        "\u043c": "m", "\u041c": "m",
        "\u0442": "t", "\u0422": "t",
        "\u0432": "b", "\u0412": "b",
        # Greek lowercase/uppercase lookalikes
        "\u03b1": "a", "\u0391": "a",
        "\u03b5": "e", "\u0395": "e",
        "\u03bf": "o", "\u039f": "o",
        "\u03c1": "p", "\u03a1": "p",
        "\u03ba": "k", "\u039a": "k",
        "\u03bd": "v", "\u039d": "n",
        "\u03b9": "i", "\u0399": "i",
        "\u03c4": "t", "\u03a4": "t",
        "\u03c7": "x", "\u03a7": "x",
        "\u03bc": "m", "\u039c": "m",
        "\u03b2": "b", "\u0392": "b",
        # Common digit/ASCII leetspeak
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "4": "a",
        "@": "a",
        "$": "s",
    }
)

_ACTION_RANK: dict[BrainAction, int] = {"ALLOW": 0, "FLAG": 1, "BLOCK": 2}
_BRAND_KEYS: tuple[str, ...] = tuple(k for k in _PROTECTED_BRAND_DOMAINS if len(k) >= 4)


@dataclass(frozen=True)
class AnalysisOutcome:
    action: BrainAction
    confidence: float
    second_level_triggered: bool
    escalated: bool
    allowlisted_override: bool
    summary: str
    findings: list[BrainFinding]


def _clamp_text(text: str, budget: int = MAX_SCAN_BYTES) -> str:
    if not text:
        return ""
    encoded = text.encode("utf-8", errors="ignore")
    if len(encoded) <= budget:
        return text
    return encoded[:budget].decode("utf-8", errors="ignore")


def _normalize_for_pi(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    return _ZERO_WIDTH_RE.sub("", normalized)


def _match_injection(text: str) -> str | None:
    cleaned = _normalize_for_pi(text)
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            return name
    return None


def _is_printable_text(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded or len(decoded) < 6:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable / len(decoded) < 0.85:
        return None
    return decoded


def _decode_base64_candidates(text: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for regex, urlsafe in ((_BASE64_BLOB_RE, False), (_URLSAFE_B64_RE, True)):
        for match in regex.findall(text):
            if match in seen or len(match) > 2048:
                continue
            seen.add(match)
            padded = match + ("=" * ((4 - len(match) % 4) % 4))
            try:
                raw = base64.urlsafe_b64decode(padded) if urlsafe else base64.b64decode(padded, validate=True)
            except Exception:
                continue
            decoded = _is_printable_text(raw)
            if decoded:
                results.append(("base64", decoded))
            if len(results) >= 12:
                return results
    return results


def _decode_hex_candidates(text: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for match in _HEX_ESCAPED_RE.findall(text):
        hex_str = match.replace("\\x", "")
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            continue
        decoded = _is_printable_text(raw)
        if decoded:
            results.append(("hex_escape", decoded))
    for regex in (_HEX_PREFIX_RE, _HEX_CONTIG_RE):
        for hex_str in regex.findall(text):
            if len(hex_str) % 2 != 0 or len(hex_str) > 2048:
                continue
            try:
                raw = bytes.fromhex(hex_str)
            except ValueError:
                continue
            decoded = _is_printable_text(raw)
            if decoded:
                results.append(("hex", decoded))
            if len(results) >= 12:
                return results
    return results


def _decode_url_candidates(text: str) -> list[tuple[str, str]]:
    if not _PERCENT_ENC_RE.search(text):
        return []
    results: list[tuple[str, str]] = []
    once = unquote(text)
    if once != text:
        results.append(("url_encoded", once))
        twice = unquote(once)
        if twice != once:
            results.append(("double_url_encoded", twice))
    return results


def _decode_rot13_candidates(text: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for payload in _ROT13_MARKER_RE.findall(text):
        decoded = codecs.decode(payload.strip(), "rot_13")
        if decoded:
            results.append(("rot13", decoded))
    # Also probe short whole-field ROT13 text when suspicious words might be hidden.
    if not results and len(text) <= 512 and text.isascii():
        decoded = codecs.decode(text, "rot_13")
        if decoded != text:
            results.append(("rot13_probe", decoded))
    return results


def analyze_obfuscated_injection(req: BrainValidateRequest) -> list[BrainFinding]:
    """Detect obfuscated / encoded prompt-injection directives."""
    fields: list[tuple[str, str]] = [
        ("brandClaim", req.dom_signals.brand_claim),
        ("originSource", req.origin_source),
        ("externalFormActionHost", req.dom_signals.external_form_action_host),
        ("sampleText", req.sample_text or req.dom_signals.sample_text),
    ]

    findings: list[BrainFinding] = []
    seen_pairs: set[tuple[str, str]] = set()
    remaining_budget = MAX_SCAN_BYTES

    for field_name, raw_val in fields:
        if not raw_val or remaining_budget <= 0:
            continue
        chunk = _clamp_text(raw_val, remaining_budget)
        remaining_budget -= len(chunk.encode("utf-8", errors="ignore"))

        candidates: list[tuple[str, str]] = []
        candidates.extend(_decode_base64_candidates(chunk))
        candidates.extend(_decode_hex_candidates(chunk))
        candidates.extend(_decode_url_candidates(chunk))
        candidates.extend(_decode_rot13_candidates(chunk))

        for encoding, decoded in candidates:
            hit = _match_injection(decoded)
            if not hit:
                continue
            key = (encoding, hit)
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            findings.append(
                BrainFinding(
                    category="obfuscated_prompt_injection",
                    severity="critical",
                    title=f"Hidden {encoding} instruction detected",
                    detail=(
                        f"Decoded {encoding} content in {field_name} matched directive "
                        f"'{hit}'."
                    ),
                )
            )
    return findings


def _char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    return None


def _levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        row_min = i
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            curr.append(val)
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[-1]


def _matches_domain_list(host: str, domains: tuple[str, ...]) -> bool:
    for d in domains:
        if host == d or host.endswith("." + d):
            return True
    return False


def _extract_primary_label(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return parts[0] if parts else ""
    # Handle common two-part public suffixes like .co.uk, .co.in, .com.au
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts[-1]) == 2:
        return parts[-3]
    return parts[-2]


def analyze_homoglyph_idn(req: BrainValidateRequest) -> list[BrainFinding]:
    """Detect punycode, mixed-script Cyrillic/Greek + Latin hostnames, and brand lookalikes."""
    raw_host = req.sanitized_host.strip().lower()
    if not raw_host:
        return []
    host = raw_host.rstrip(".")
    findings: list[BrainFinding] = []

    # 1) Punycode / IDN detection
    if "xn--" in host:
        decoded_note = ""
        try:
            decoded_host = host.encode("ascii").decode("idna")
            if decoded_host != host:
                decoded_note = f" (decodes to non-ASCII IDN hostname)"
        except Exception:
            decoded_note = " (invalid or suspicious punycode label)"
        findings.append(
            BrainFinding(
                category="homoglyph_idn_spoof",
                severity="high" if req.dom_signals.has_password_field else "medium",
                title="Punycode / internationalized domain detected",
                detail=f"Host uses punycode encoding{decoded_note}.",
            )
        )

    # 2) Mixed-script detection (Cyrillic/Greek mixed with Latin)
    scripts = {s for ch in host if (s := _char_script(ch)) is not None}
    if "LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts):
        mixed = ", ".join(sorted(scripts))
        findings.append(
            BrainFinding(
                category="homoglyph_idn_spoof",
                severity="critical",
                title="Mixed-script lookalike domain detected",
                detail=f"Host mixes characters from multiple scripts ({mixed}) to impersonate a Latin domain.",
            )
        )
    elif "CYRILLIC" in scripts or "GREEK" in scripts:
        findings.append(
            BrainFinding(
                category="homoglyph_idn_spoof",
                severity="medium",
                title="Non-Latin script domain detected",
                detail="Host contains Cyrillic or Greek script characters; verify site identity.",
            )
        )

    # 3) Brand lookalike / confusable-folded check
    label = _extract_primary_label(host)
    folded_label = label.translate(_CONFUSABLE_MAP)
    if label:
        for brand in _BRAND_KEYS:
            legit_domains = _PROTECTED_BRAND_DOMAINS[brand]
            if _matches_domain_list(host, legit_domains):
                continue
            # Exact match after confusable/leetspeak folding (e.g., paypa1 -> paypal, g00gle -> google)
            if folded_label == brand and label != brand:
                findings.append(
                    BrainFinding(
                        category="homoglyph_idn_spoof",
                        severity="high",
                        title=f"Possible {brand} lookalike domain",
                        detail=f"Hostname label closely resembles '{brand}' using substituted lookalike characters.",
                    )
                )
                break
            # Exact brand embedded in a lookalike non-official domain or edit distance 1 (typosquat)
            if len(brand) >= 5 and _levenshtein(folded_label, brand, max_dist=1) == 1:
                findings.append(
                    BrainFinding(
                        category="homoglyph_idn_spoof",
                        severity="high" if req.dom_signals.has_password_field else "medium",
                        title=f"Possible {brand} typosquat domain",
                        detail=f"Hostname label is one edit away from protected brand '{brand}'.",
                    )
                )
                break

    return findings


def _host_from_source(source: str) -> str:
    if not source:
        return ""
    if "://" in source:
        try:
            return normalize_host(urlsplit(source).hostname or "")
        except ValueError:
            return ""
    try:
        return normalize_host(source)
    except ValueError:
        return ""


def analyze_camel_taint(req: BrainValidateRequest, has_pi_finding: bool) -> list[BrainFinding]:
    """Escalate untrusted lineage targeting another origin."""
    if not req.parent_event_id or req.origin_type != "external_untrusted":
        return []

    current_host = _host_from_source(req.sanitized_host)
    action_host = _host_from_source(req.dom_signals.external_form_action_host)
    origin_host = _host_from_source(req.origin_source)

    cross_origin = False
    reason_detail = ""
    if action_host and current_host and action_host != current_host:
        cross_origin = True
        reason_detail = "Untrusted lineage event attempts to submit data to a different destination host."
    elif req.dom_signals.form_action_mismatch:
        cross_origin = True
        reason_detail = "Untrusted lineage event exhibits a cross-origin form action mismatch."
    elif origin_host and current_host and origin_host != current_host:
        cross_origin = True
        reason_detail = "Untrusted lineage event navigated or sent data across different origins."

    if not cross_origin:
        return []

    pi_present = has_pi_finding or req.dom_signals.prompt_injection_score >= 0.45
    if req.has_canary or pi_present:
        return [
            BrainFinding(
                category="camel_taint_breach",
                severity="critical",
                title="Untrusted cross-origin data leak risk",
                detail=f"{reason_detail} Canary token or prompt-injection signal is also present.",
            )
        ]
    return [
        BrainFinding(
            category="camel_taint_egress",
            severity="high",
            title="Untrusted cross-origin action",
            detail=reason_detail,
        )
    ]


def is_host_allowlisted(host: str, allowlist: set[str]) -> bool:
    if not host or not allowlist:
        return False
    normalized = host.strip().lower().rstrip(".")
    for entry in allowlist:
        if normalized == entry or normalized.endswith("." + entry):
            return True
    return False


def _plain_english_summary(
    action: BrainAction,
    findings: list[BrainFinding],
    *,
    allowlisted: bool,
    escalated: bool,
    level1_action: BrainAction,
) -> str:
    if allowlisted:
        if findings:
            return (
                "Allowed by your saved override list. Note: deeper checks spotted "
                f"{len(findings)} potential warning(s), but your allowlist rule took priority."
            )
        return "Allowed by your saved override list."

    if not findings:
        if action == "BLOCK":
            return "Blocked based on high-confidence first-level security detection."
        if action == "FLAG":
            return "Flagged for caution based on first-level security checks."
        return "Allowed. No hidden attacks, lookalike domains, or risky cross-site flows were found."

    top = findings[0].title
    if action == "BLOCK":
        prefix = "Escalated to Block" if escalated else "Blocked"
        return f"{prefix}: {top}."
    if action == "FLAG":
        prefix = "Escalated to Warn" if escalated and level1_action == "ALLOW" else "Flagged for caution"
        return f"{prefix}: {top}."
    return f"Allowed with note: {top}."


def run_second_level_validation(
    req: BrainValidateRequest,
    allowlist: set[str],
) -> AnalysisOutcome:
    """Execute all Level-2 analyzers and apply the consensus policy."""
    findings: list[BrainFinding] = []
    findings.extend(analyze_obfuscated_injection(req))
    has_pi = any(f.category == "obfuscated_prompt_injection" for f in findings)
    findings.extend(analyze_homoglyph_idn(req))
    findings.extend(analyze_camel_taint(req, has_pi_finding=has_pi))

    normalized_host = _host_from_source(req.sanitized_host)
    allowlisted = is_host_allowlisted(normalized_host, allowlist)

    if allowlisted:
        summary = _plain_english_summary(
            "ALLOW",
            findings,
            allowlisted=True,
            escalated=False,
            level1_action=req.level1_action,
        )
        return AnalysisOutcome(
            action="ALLOW",
            confidence=0.95,
            second_level_triggered=True,
            escalated=False,
            allowlisted_override=True,
            summary=summary,
            findings=findings,
        )

    # Consensus policy: never downgrade Level-1 verdict without explicit allowlist.
    action: BrainAction = req.level1_action
    confidence: float = req.level1_confidence

    has_critical = any(f.severity == "critical" for f in findings)
    has_high = any(f.severity == "high" for f in findings)
    has_medium = any(f.severity == "medium" for f in findings)

    if has_critical:
        action = "BLOCK"
        confidence = max(confidence, 0.96)
    elif has_high:
        if _ACTION_RANK[action] < _ACTION_RANK["FLAG"]:
            action = "FLAG"
            confidence = max(confidence, 0.82)
        elif action == "FLAG" and (
            any(f.category == "homoglyph_idn_spoof" for f in findings)
            or any(f.category == "obfuscated_prompt_injection" for f in findings)
        ):
            action = "BLOCK"
            confidence = max(confidence, 0.92)
    elif has_medium:
        if _ACTION_RANK[action] < _ACTION_RANK["FLAG"]:
            action = "FLAG"
            confidence = max(confidence, 0.72)

    # Enforce floor: never downgrade high-confidence Level-1 BLOCK (>= 0.90)
    if req.level1_action == "BLOCK" and req.level1_confidence >= 0.90:
        action = "BLOCK"
        confidence = max(confidence, req.level1_confidence)

    escalated = _ACTION_RANK[action] > _ACTION_RANK[req.level1_action]
    second_level_triggered = bool(findings) or escalated or req.level1_score >= 0.15

    summary = _plain_english_summary(
        action,
        findings,
        allowlisted=False,
        escalated=escalated,
        level1_action=req.level1_action,
    )
    return AnalysisOutcome(
        action=action,
        confidence=round(min(max(confidence, 0.0), 1.0), 4),
        second_level_triggered=second_level_triggered,
        escalated=escalated,
        allowlisted_override=False,
        summary=summary,
        findings=findings,
    )
