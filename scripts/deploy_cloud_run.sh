#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${GOOGLE_CLOUD_PROJECT:-}"
REGION="${GCP_REGION:-asia-south1}"
SERVICE_NAME="${CLOUD_RUN_SERVICE:-pbaa-verify}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Error: GOOGLE_CLOUD_PROJECT is not set." >&2
  exit 1
fi

ENV_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pbaa-env.XXXXXX")"
ENV_FILE="${ENV_DIR}/env.yaml"
: > "${ENV_FILE}"
chmod 600 "${ENV_FILE}"
trap 'rm -rf "${ENV_DIR}"' EXIT INT TERM

SECRETS_LIST=()

normalize_secret_ref() {
  local ref="$1"
  if [[ "${ref}" == *:* ]]; then
    printf '%s' "${ref}"
  else
    printf '%s:latest' "${ref}"
  fi
}

declare -a SECRET_KEYS=(
  "GEMINI_API_KEY:GEMINI_API_KEY_SECRET"
  "WEB_RISK_API_KEY:WEB_RISK_API_KEY_SECRET"
  "SAFE_BROWSING_API_KEY:SAFE_BROWSING_API_KEY_SECRET"
  "PBAA_AGENT_TOKENS_JSON:PBAA_AGENT_TOKENS_SECRET"
)

for mapping in "${SECRET_KEYS[@]}"; do
  env_name="${mapping%%:*}"
  secret_var="${mapping##*:}"
  secret_ref="${!secret_var:-}"
  raw_val="${!env_name:-}"
  if [[ -n "${secret_ref}" ]]; then
    SECRETS_LIST+=("${env_name}=$(normalize_secret_ref "${secret_ref}")")
  elif [[ -n "${raw_val}" ]]; then
    echo "Warning: ${env_name} provided as plaintext env var; prefer ${secret_var} (Secret Manager)." >&2
  fi
done

# Write YAML env-vars file safely (handles JSON commas, quotes, colons, etc.)
PROJECT_ID="${PROJECT_ID}" \
ENVIRONMENT="${ENVIRONMENT:-production}" \
REPUTATION_PROVIDER="${REPUTATION_PROVIDER:-mock}" \
STORAGE_BACKEND="${STORAGE_BACKEND:-memory}" \
python3 - "${ENV_FILE}" <<'PYEOF'
import json
import os
import sys

out_path = sys.argv[1]

entries: dict[str, str] = {
    "GOOGLE_CLOUD_PROJECT": os.environ["PROJECT_ID"],
    "ENVIRONMENT": os.environ["ENVIRONMENT"],
    "REPUTATION_PROVIDER": os.environ["REPUTATION_PROVIDER"],
    "STORAGE_BACKEND": os.environ["STORAGE_BACKEND"],
}

optional_keys = [
    "GEMINI_MODEL",
    "GCS_BUCKET_NAME",
    "FIRESTORE_COLLECTION",
    "INITIAL_RULES_VERSION",
    "TELEMETRY_JSONL_PATH",
    "ALLOW_DEV_DEFAULT_TOKEN",
    "GRAPH_MAX_HOPS",
    "GRAPH_EVENT_DEADLINE_SEC",
    "REPUTATION_TIMEOUT_SEC",
    "GEMINI_TIMEOUT_SEC",
    "RATE_LIMIT_PER_MIN",
    "DEMO_RATE_LIMIT_PER_MIN",
    "PATCH_MIN_QUORUM",
    "TRUSTED_PROXY_HOPS",
]

for key in optional_keys:
    val = os.environ.get(key)
    if val is not None and val != "":
        entries[key] = val

# Only include plaintext secret env vars when no Secret Manager ref is supplied
secret_fallbacks = [
    ("GEMINI_API_KEY", "GEMINI_API_KEY_SECRET"),
    ("WEB_RISK_API_KEY", "WEB_RISK_API_KEY_SECRET"),
    ("SAFE_BROWSING_API_KEY", "SAFE_BROWSING_API_KEY_SECRET"),
    ("PBAA_AGENT_TOKENS_JSON", "PBAA_AGENT_TOKENS_SECRET"),
]

for env_name, secret_var in secret_fallbacks:
    if not os.environ.get(secret_var):
        raw_val = os.environ.get(env_name)
        if raw_val:
            entries[env_name] = raw_val

with open(out_path, "w", encoding="utf-8") as fh:
    for key, val in entries.items():
        # json.dumps produces valid YAML 1.2 double-quoted scalars
        fh.write(f"{key}: {json.dumps(val)}\n")
PYEOF

GCLOUD_ARGS=(
  run deploy "${SERVICE_NAME}"
  --source cloud-agent
  --project "${PROJECT_ID}"
  --region "${REGION}"
  --timeout 30
  --memory 512Mi
  --concurrency 40
  --allow-unauthenticated
  --env-vars-file "${ENV_FILE}"
)

if [[ ${#SECRETS_LIST[@]} -gt 0 ]]; then
  SECRETS_ARG="$(IFS=,; echo "${SECRETS_LIST[*]}")"
  GCLOUD_ARGS+=(--set-secrets "${SECRETS_ARG}")
fi

echo "Deploying ${SERVICE_NAME} to Cloud Run (${PROJECT_ID}, ${REGION})..."
gcloud "${GCLOUD_ARGS[@]}"

echo "Deployment complete. Check /health and / (Judge Sandbox) on the Cloud Run service URL."
