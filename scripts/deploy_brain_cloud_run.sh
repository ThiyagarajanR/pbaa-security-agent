#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${GOOGLE_CLOUD_PROJECT:-}"
REGION="${GCP_REGION:-asia-south1}"
SERVICE_NAME="${BRAIN_CLOUD_RUN_SERVICE:-pbaa-brain}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Error: GOOGLE_CLOUD_PROJECT is not set." >&2
  exit 1
fi

ENV_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pbaa-brain-env.XXXXXX")"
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

if [[ -n "${BRAIN_API_KEY_SECRET:-}" ]]; then
  SECRETS_LIST+=("BRAIN_API_KEY=$(normalize_secret_ref "${BRAIN_API_KEY_SECRET}")")
elif [[ -n "${BRAIN_API_KEY:-}" ]]; then
  echo "Warning: BRAIN_API_KEY provided as plaintext env var; prefer BRAIN_API_KEY_SECRET (Secret Manager)." >&2
fi

if [[ -n "${GEMINI_API_KEY_SECRET:-}" ]]; then
  SECRETS_LIST+=("GEMINI_API_KEY=$(normalize_secret_ref "${GEMINI_API_KEY_SECRET}")")
elif [[ -n "${GEMINI_API_KEY:-}" ]]; then
  echo "Warning: GEMINI_API_KEY provided as plaintext env var; prefer GEMINI_API_KEY_SECRET (Secret Manager)." >&2
fi

# Write YAML env-vars file safely (handles quotes, colons, JSON, etc.)
PROJECT_ID="${PROJECT_ID}" \
ENVIRONMENT="${ENVIRONMENT:-production}" \
BRAIN_DATA_DIR="${BRAIN_DATA_DIR:-/data}" \
python3 - "${ENV_FILE}" <<'PYEOF'
import json
import os
import sys

out_path = sys.argv[1]

entries: dict[str, str] = {
    "GOOGLE_CLOUD_PROJECT": os.environ["PROJECT_ID"],
    "ENVIRONMENT": os.environ["ENVIRONMENT"],
    "BRAIN_DATA_DIR": os.environ["BRAIN_DATA_DIR"],
}

optional_keys = [
    "BRAIN_GEMINI_MODEL",
    "GEMINI_MODEL",
    "BRAIN_GEMINI_TIMEOUT_SEC",
    "BRAIN_MAX_CONTEXT_CHARS",
    "BRAIN_CONFIDENCE_THRESHOLD",
    "BRAIN_LOG_LEVEL",
]

for key in optional_keys:
    val = os.environ.get(key)
    if val is not None and val != "":
        entries[key] = val

# Only include plaintext secret env vars when no Secret Manager ref is supplied
if not os.environ.get("BRAIN_API_KEY_SECRET"):
    raw_val = os.environ.get("BRAIN_API_KEY")
    if raw_val:
        entries["BRAIN_API_KEY"] = raw_val

if not os.environ.get("GEMINI_API_KEY_SECRET"):
    raw_gem = os.environ.get("GEMINI_API_KEY")
    if raw_gem:
        entries["GEMINI_API_KEY"] = raw_gem

with open(out_path, "w", encoding="utf-8") as fh:
    for key, val in entries.items():
        # json.dumps produces valid YAML 1.2 double-quoted scalars
        fh.write(f"{key}: {json.dumps(val)}\n")
PYEOF

GCLOUD_ARGS=(
  run deploy "${SERVICE_NAME}"
  --source brain-service
  --project "${PROJECT_ID}"
  --region "${REGION}"
  --timeout 30
  --memory 512Mi
  --concurrency 40
  --no-allow-unauthenticated
  --env-vars-file "${ENV_FILE}"
)

if [[ ${#SECRETS_LIST[@]} -gt 0 ]]; then
  SECRETS_ARG="$(IFS=,; echo "${SECRETS_LIST[*]}")"
  GCLOUD_ARGS+=(--set-secrets "${SECRETS_ARG}")
fi

echo "Deploying ${SERVICE_NAME} to Cloud Run (${PROJECT_ID}, ${REGION}, internal IAM auth)..."
gcloud "${GCLOUD_ARGS[@]}"

echo "Deployment complete. Grant roles/run.invoker to the cloud-agent service account."
