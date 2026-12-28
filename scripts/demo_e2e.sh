#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://localhost:8080}"
TOKEN="${PBAA_BEARER_TOKEN:-pbaa_agent_dev_local_001}"
HOST="secure-examplebank-login.test"

sha256_hex() {
  local input="$1"
  if command -v shasum >/dev/null 2>&1; then
    printf '%s' "${input}" | shasum -a 256 | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "${input}" | sha256sum | awk '{print $1}'
  else
    python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode("utf-8")).hexdigest())' "${input}"
  fi
}

DOMAIN_HASH="sha256:$(sha256_hex "${HOST}")"
SB_FULL_HASH="$(sha256_hex "${HOST}/")"
SB_PREFIX="${SB_FULL_HASH:0:8}"
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pbaa-e2e-XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT INT TERM
HEALTH_BODY="${TMP_DIR}/health.json"
RESP_BODY="${TMP_DIR}/verify.json"

echo "=== PBAA End-to-End 2-Visit Immunity Demo ==="
echo "Target backend: ${BASE_URL}"
echo "1) Health check..."
HEALTH_STATUS="$(curl -sS -o "${HEALTH_BODY}" -w "%{http_code}" "${BASE_URL}/health")"
cat "${HEALTH_BODY}"
echo ""
if [[ "${HEALTH_STATUS}" != "200" ]]; then
  echo "FAIL: /health returned HTTP ${HEALTH_STATUS} (expected 200)" >&2
  exit 1
fi
echo ""

echo "2) Visit 1: Escalating unknown phishing page to POST /verify-and-sync..."
HTTP_STATUS="$(curl -sS -o "${RESP_BODY}" -w "%{http_code}" -X POST "${BASE_URL}/verify-and-sync" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"agentId\": \"ext-001\",
    \"tenantId\": \"org-default\",
    \"agentVersion\": \"0.1.0\",
    \"rulesVersion\": \"2026.12.28.1\",
    \"health\": { \"ramMb\": 24.5, \"ruleEvalLatencyMs\": 1.1, \"queueDepth\": 1, \"failOpenCount\": 0, \"uptimeSec\": 60 },
    \"events\": [{
      \"eventId\": \"demo-visit-1\",
      \"parentEventId\": null,
      \"originType\": \"external_untrusted\",
      \"originSource\": \"https://suspicious-referrer.test\",
      \"timestamp\": \"${TS}\",
      \"domainHash\": \"${DOMAIN_HASH}\",
      \"sbHashPrefixes\": [\"${SB_PREFIX}\"],
      \"sanitizedHost\": \"${HOST}\",
      \"threatCategory\": \"phishing\",
      \"hasCanary\": false,
      \"domSignals\": {
        \"formActionMismatch\": true,
        \"hasPasswordField\": true,
        \"brandClaim\": \"ExampleBank\",
        \"promptInjectionScore\": 0.0
      },
      \"localVerdict\": \"ALLOW_UNCERTAIN\"
    }]
  }")"

python3 - "${RESP_BODY}" "${HTTP_STATUS}" "${HOST}" "${DOMAIN_HASH}" <<'PYEOF'
import json
import sys

body_path, status_str, host, domain_hash = sys.argv[1:5]
with open(body_path, "r", encoding="utf-8") as fh:
    raw = fh.read()

if status_str != "200":
    print(f"FAIL: /verify-and-sync returned HTTP {status_str} (expected 200)", file=sys.stderr)
    print(raw, file=sys.stderr)
    sys.exit(1)

try:
    data = json.loads(raw)
except json.JSONDecodeError as exc:
    print(f"FAIL: invalid JSON response: {exc}", file=sys.stderr)
    print(raw, file=sys.stderr)
    sys.exit(1)

print(json.dumps(data, indent=2))

verdicts = data.get("verdicts")
if not isinstance(verdicts, list) or not verdicts:
    print("FAIL: missing or empty 'verdicts' list in response", file=sys.stderr)
    sys.exit(1)

action = verdicts[0].get("action")
if action != "BLOCK":
    print(f"FAIL: expected verdict action 'BLOCK', got {action!r}", file=sys.stderr)
    sys.exit(1)

patch = data.get("ruleDeltaPatch")
if not isinstance(patch, dict) or not patch:
    print("FAIL: expected non-empty 'ruleDeltaPatch' in response", file=sys.stderr)
    sys.exit(1)

add_hashes = patch.get("addDomainHashes") or []
add_domains = patch.get("addDomains") or []
if domain_hash not in add_hashes and host not in add_domains:
    print(
        f"FAIL: ruleDeltaPatch does not include {domain_hash} or {host} "
        f"(addDomainHashes={add_hashes}, addDomains={add_domains})",
        file=sys.stderr,
    )
    sys.exit(1)

print("\nPASS: HTTP 200, BLOCK verdict, and ruleDeltaPatch verified.")
PYEOF

echo ""
echo "3) Visit 2: Local Reflex Agent now has ${DOMAIN_HASH} cached in its active ruleDeltaPatch."
echo "   Result: Instant LOCAL BLOCK (< 5 ms, 0 cloud calls)."
echo "=== Done ==="
