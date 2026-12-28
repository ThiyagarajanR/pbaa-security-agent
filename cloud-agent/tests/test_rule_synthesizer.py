"""RE2 regex validation, ReDoS rejection, protected allowlist, and delta sync tests."""

from __future__ import annotations

import hashlib

import pytest

from app.rules.synthesizer import RuleSynthesizer
from app.rules.validator import is_protected_domain, validate_regex_re2
from app.schemas import DomSignals, EventVerdict, SecurityEvent
from app.storage.memory import InMemoryStore


@pytest.mark.parametrize(
    "pattern",
    [
        r"(a+)+$",
        r"([a-zA-Z]+)*$",
        r"(a|aa)+",
        r"(?=.*password).+",
        r"(foo)\1",
        "a" * 300,
    ],
)
def test_unsafe_regex_rejected(pattern: str):
    ok, reason = validate_regex_re2(pattern)
    assert ok is False
    assert reason


def test_safe_re2_regex_accepted():
    ok, _ = validate_regex_re2(r"^https?://[a-z0-9-]+\.examplebank-login\.test/")
    assert ok is True


def test_protected_domains_blocked_from_patching():
    assert is_protected_domain("google.com") is True
    assert is_protected_domain("accounts.google.com") is True
    assert is_protected_domain("github.com") is True
    assert is_protected_domain("localhost") is True
    assert is_protected_domain("secure-examplebank-login.test") is False


@pytest.mark.asyncio
async def test_synthesizer_skips_protected_domain_and_emits_stale_delta():
    store = InMemoryStore(initial_version="2026.12.28.1")
    synth = RuleSynthesizer(store, confidence_threshold=0.85)

    protected_evt = SecurityEvent(
        event_id="evt-p1",
        timestamp="2026-12-28T12:00:00Z",
        domain_hash=f"sha256:{hashlib.sha256(b'google.com').hexdigest()}",
        sanitized_host="google.com",
        dom_signals=DomSignals(),
    )
    bad_evt = SecurityEvent(
        event_id="evt-b1",
        timestamp="2026-12-28T12:00:01Z",
        domain_hash=f"sha256:{hashlib.sha256(b'phish-site.test').hexdigest()}",
        sanitized_host="phish-site.test",
        dom_signals=DomSignals(form_action_mismatch=True, has_password_field=True),
    )

    verdicts = [
        EventVerdict(event_id="evt-p1", action="BLOCK", confidence=0.95, hop_count=1, reason="test"),
        EventVerdict(event_id="evt-b1", action="BLOCK", confidence=0.94, hop_count=1, reason="phish"),
    ]

    ver, patch = await synth.synthesize(
        client_rules_version="2026.12.28.1",
        events=[protected_evt, bad_evt],
        verdicts=verdicts,
        candidate_regex=[
            {"ruleId": "rx-bad", "pattern": r"(a+)+$", "category": "phishing", "action": "BLOCK"},
            {
                "ruleId": "rx-good",
                "pattern": r"^https?://phish-site\.test/login",
                "category": "phishing",
                "action": "BLOCK",
            },
        ],
    )
    assert ver == "2026.12.28.2"
    assert patch is not None
    assert "google.com" not in patch.add_domains
    assert "phish-site.test" in patch.add_domains
    assert [r.rule_id for r in patch.add_regex] == ["rx-good"]

    # Stale agent heartbeat (events=[]) automatically receives missed delta patch
    ver2, delta = await synth.synthesize(
        client_rules_version="2026.12.28.1",
        events=[],
        verdicts=[],
    )
    assert ver2 == "2026.12.28.2"
    assert delta is not None
    assert "phish-site.test" in delta.add_domains
