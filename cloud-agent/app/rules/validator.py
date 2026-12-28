"""RE2 linear-time regex validator and protected top-domain allowlist guard."""

from __future__ import annotations

import re

try:
    import re2 as _re2  # type: ignore

    HAS_GOOGLE_RE2 = True
except ImportError:  # pragma: no cover
    _re2 = None
    HAS_GOOGLE_RE2 = False


MAX_REGEX_LENGTH = 256

# Core infrastructure domains that auto-synthesized patches may NEVER block.
PROTECTED_DOMAINS = frozenset(
    {
        "google.com",
        "www.google.com",
        "accounts.google.com",
        "cloud.google.com",
        "github.com",
        "www.github.com",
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


def is_protected_domain(host: str) -> bool:
    """Return True if host matches or is a subdomain of a protected anchor domain."""
    normalized = normalize_hostname(host)
    if not normalized:
        return True
    if normalized in PROTECTED_DOMAINS:
        return True
    for anchor in PROTECTED_DOMAINS:
        if normalized.endswith("." + anchor):
            return True
    return False


def normalize_hostname(raw: str) -> str:
    """Normalize a hostname safely (strips scheme, port, path, trailing dot)."""
    host = (raw or "").strip().lower()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in host:
        host = host.split(":", 1)[0]
    return host.rstrip(".")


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
