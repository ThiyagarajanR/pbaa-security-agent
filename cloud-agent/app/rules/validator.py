"""RE2 linear-time regex validator and protected top-domain allowlist guard."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

try:
    import re2 as _re2  # type: ignore

    HAS_GOOGLE_RE2 = True
except ImportError:  # pragma: no cover
    _re2 = None
    HAS_GOOGLE_RE2 = False


MAX_REGEX_LENGTH = 256

# Core infrastructure and major brand domains that auto-synthesized patches may NEVER block.
PROTECTED_DOMAINS = frozenset(
    {
        "google.com",
        "www.google.com",
        "accounts.google.com",
        "cloud.google.com",
        "github.com",
        "www.github.com",
        "paypal.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "chase.com",
        "hdfcbank.com",
        "icicibank.com",
        "onlinesbi.sbi",
        "sbi.co.in",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "example.com",
        "wikipedia.org",
        "mozilla.org",
    }
)

# Extra syntactic guards against lookarounds, backreferences, and classic nested quantifiers
_LOOKAROUND_OR_BACKREF_RE = re.compile(r"\(\?[=!<]|\\[1-9]")
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*?{]|\([^)]*\|[^)]*\)[+*]{1,}")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_DISALLOWED_SCHEMES = ("javascript:", "data:", "vbscript:", "file:")


def is_protected_domain(host: str) -> bool:
    """Return True if host matches or is a subdomain of a protected anchor domain."""
    normalized = normalize_hostname(host)
    if not normalized:
        return False
    if normalized in PROTECTED_DOMAINS:
        return True
    for anchor in PROTECTED_DOMAINS:
        if normalized.endswith("." + anchor):
            return True
    return False


def normalize_hostname(raw: str) -> str:
    """Normalize a hostname safely using urlsplit; reject unsafe URLs and spoofs."""
    if not isinstance(raw, str):
        return ""
    candidate = raw.strip()
    if not candidate:
        return ""
    # Reject null bytes, backslashes, and ASCII control chars (incl. CRLF).
    if "\x00" in candidate or "\\" in candidate:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return ""

    lower = candidate.lower()
    if lower.startswith(_DISALLOWED_SCHEMES):
        return ""

    if "://" in candidate:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"}:
            return ""
    else:
        parsed = urlsplit(f"http://{candidate}")

    # Reject userinfo spoofing such as https://evil.com@www.google.com/
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return ""

    try:
        hostname = parsed.hostname
    except ValueError:
        return ""
    if not hostname:
        return ""

    # Guard against truncated bracketed IPv6 fragments or leftover brackets.
    if "[" in hostname or "]" in hostname or "%" in hostname:
        return ""

    return hostname.lower().rstrip(".")


def is_valid_safe_domain(host: str) -> bool:
    normalized = normalize_hostname(host)
    if not normalized or is_protected_domain(normalized):
        return False
    return bool(_HOSTNAME_RE.match(normalized))


def validate_regex_re2(pattern: str) -> tuple[bool, str]:
    """Validate that a regex is linear-time safe (RE2-compatible, <=256 chars, no ReDoS)."""
    if not isinstance(pattern, str) or not pattern:
        return False, "Pattern must be a non-empty string"
    if len(pattern) > MAX_REGEX_LENGTH:
        return False, f"Pattern exceeds max length ({MAX_REGEX_LENGTH})"
    if _LOOKAROUND_OR_BACKREF_RE.search(pattern):
        return False, "Lookarounds and backreferences are disallowed for RE2 safety"
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return False, "Nested quantifier pattern rejected as potential ReDoS"

    if HAS_GOOGLE_RE2 and _re2 is not None:
        try:
            _re2.compile(pattern)
        except Exception as exc:
            return False, f"RE2 compilation failed: {exc}"
    else:  # pragma: no cover
        try:
            re.compile(pattern)
        except re.error as exc:
            return False, f"Regex compilation failed: {exc}"

    return True, "ok"
