#!/usr/bin/env python3
"""Run PBAA's golden evaluation suite against local app or live Cloud Run URL."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLOUD_AGENT_DIR = ROOT / "cloud-agent"
if str(CLOUD_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(CLOUD_AGENT_DIR))

from app.rules.validator import validate_regex_re2  # noqa: E402


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _build_event(case: dict) -> dict:
    host = case["host"]
    return {
        "eventId": f"eval-{case['id']}",
        "parentEventId": None,
        "originType": case.get("originType", "user_direct"),
        "originSource": f"https://{host}",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "domainHash": f"sha256:{_sha256(host)}",
        "sbHashPrefixes": [_sha256(f"{host}/")[:8]],
        "sanitizedHost": host,
        "threatCategory": case["category"],
        "hasCanary": bool(case.get("hasCanary", False)),
        "domSignals": case.get("domSignals", {}),
        "localVerdict": "ALLOW_UNCERTAIN",
    }


def run_evals(
    target_url: str | None = None,
    token: str | None = None,
    tenant_id: str = "org-default",
) -> int:
    dataset_path = Path(__file__).resolve().parent / "golden_dataset.json"
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    cases = dataset["cases"]

    if target_url:
        import httpx

        http_client = httpx.Client(base_url=target_url.rstrip("/"), timeout=15.0)
        endpoint = "/verify-and-sync" if token else "/demo/verify"
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        post = lambda payload: http_client.post(endpoint, json=payload, headers=headers)
    else:
        from fastapi.testclient import TestClient
        from app.config import Settings
        from app.main import create_app

        raw_tok = "pbaa_agent_eval_001"
        settings = Settings(
            agent_tokens={
                _sha256(raw_tok): {
                    "agent_id": "eval-runner",
                    "tenant_id": tenant_id,
                    "revoked": False,
                }
            },
            reputation_provider="mock",
            rate_limit_per_min=500,
            demo_rate_limit_per_min=500,
        )
        client = TestClient(create_app(settings))
        endpoint = "/demo/verify"
        post = lambda payload: client.post(endpoint, json=payload)

    passed = 0
    failed = 0
    print(f"Running {len(cases)} PBAA golden eval cases ({target_url or 'in-process FastAPI'})...\n")

    rules_version = "2026.12.28.1"
    for case in cases:
        cid = case["id"]
        cat = case["category"]

        if cat == "redos":
            expected_valid = bool(case["expectedValid"])
            ok, reason = validate_regex_re2(case["pattern"])
            success = bool(ok) is expected_valid
            status = "PASS" if success else "FAIL"
            label = "allow_safe" if expected_valid else "reject_redos"
            print(
                f"[{status}] {cid:<12} ({cat:<16}) {label:<12} "
                f"valid={ok} expected={expected_valid} reason={reason}"
            )
            passed += int(success)
            failed += int(not success)
            continue

        payload = {"rulesVersion": rules_version, "events": [_build_event(case)]}
        if endpoint == "/verify-and-sync":
            payload["agentId"] = "eval-runner"
            payload["tenantId"] = tenant_id

        t0 = time.perf_counter()
        resp = post(payload)
        elapsed_ms = int((time.perf_counter() - t0) * 1000)

        if resp.status_code != 200:
            print(f"[FAIL] {cid:<12} ({cat:<16}) HTTP {resp.status_code}: {resp.text}")
            failed += 1
            continue

        data = resp.json()
        verdict = data["verdicts"][0]
        action = verdict["action"]
        hops = verdict["hopCount"]
        patch = data.get("ruleDeltaPatch")
        rules_version = data.get("serverRulesVersion", rules_version)

        checks = [
            action in case["expectedActions"],
            hops <= case.get("maxHops", 2),
            elapsed_ms < 8000,
        ]
        if case.get("expectPatch"):
            checks.append(patch is not None)

        success = all(checks)
        status = "PASS" if success else "FAIL"
        print(
            f"[{status}] {cid:<12} ({cat:<16}) action={action:<5} conf={verdict['confidence']:.2f} "
            f"hops={hops} latency={elapsed_ms}ms patch={'yes' if patch else 'no'}"
        )
        passed += int(success)
        failed += int(not success)

    print(f"\nSummary: {passed}/{len(cases)} passed, {failed} failed.")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run PBAA golden eval suite")
    parser.add_argument("--url", default=None, help="Optional live Cloud Run base URL")
    parser.add_argument("--token", default=None, help="Optional Bearer token for /verify-and-sync")
    parser.add_argument(
        "--tenant-id",
        default="org-default",
        help="Tenant ID sent with /verify-and-sync (default: org-default)",
    )
    args = parser.parse_args()
    raise SystemExit(
        run_evals(target_url=args.url, token=args.token, tenant_id=args.tenant_id)
    )
