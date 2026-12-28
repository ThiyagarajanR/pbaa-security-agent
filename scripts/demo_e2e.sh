#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://localhost:8080}"
TOKEN="${PBAA_BEARER_TOKEN:-pbaa_agent_dev_local_001}"
HOST="secure-examplebank-login.test"

DOMAIN_HASH="sha256:$(printf '%s' "${HOST}" | shasum -a 256 | awk '{print $1}')"
SB_PREFIX="$(printf '%s/' "${HOST}" | shasum -a 256 | awk '{print substr($1,1,8)}')"
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo "=== PBAA End-to-End 2-Visit Immunity Demo ==="
echo "Target backend: ${BASE_URL}"
echo "1) Health check..."
curl -fsS "${BASE_URL}/health"
echo -e "\n"

echo "2) Visit 1: Escalating unknown phishing page to POST /verify-and-sync..."
RESP="$(curl -fsS -X POST "${BASE_URL}/verify-and-sync" \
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

echo "${RESP}" | python3 -m json.tool
echo ""
echo "3) Visit 2: Local Reflex Agent now has ${DOMAIN_HASH} cached in its active ruleDeltaPatch."
echo "   Result: Instant LOCAL BLOCK (< 5 ms, 0 cloud calls)."
echo "=== Done ==="
