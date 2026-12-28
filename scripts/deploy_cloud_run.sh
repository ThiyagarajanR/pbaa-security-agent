#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${GOOGLE_CLOUD_PROJECT:-}"
REGION="${GCP_REGION:-asia-south1}"
SERVICE_NAME="${CLOUD_RUN_SERVICE:-pbaa-verify}"

if [[ -z "$PROJECT_ID" ]]; then
  echo "Error: GOOGLE_CLOUD_PROJECT is not set." >&2
  exit 1
fi

echo "Deploying ${SERVICE_NAME} to Cloud Run (${PROJECT_ID}, ${REGION})..."

ENV_VARS="GOOGLE_CLOUD_PROJECT=${PROJECT_ID},REPUTATION_PROVIDER=${REPUTATION_PROVIDER:-mock},STORAGE_BACKEND=${STORAGE_BACKEND:-memory}"
if [[ -n "${GEMINI_API_KEY:-}" ]]; then
  ENV_VARS="${ENV_VARS},GEMINI_API_KEY=${GEMINI_API_KEY}"
fi
if [[ -n "${WEB_RISK_API_KEY:-}" ]]; then
  ENV_VARS="${ENV_VARS},WEB_RISK_API_KEY=${WEB_RISK_API_KEY}"
fi
if [[ -n "${SAFE_BROWSING_API_KEY:-}" ]]; then
  ENV_VARS="${ENV_VARS},SAFE_BROWSING_API_KEY=${SAFE_BROWSING_API_KEY}"
fi
if [[ -n "${PBAA_AGENT_TOKENS_JSON:-}" ]]; then
  ENV_VARS="${ENV_VARS},PBAA_AGENT_TOKENS_JSON=${PBAA_AGENT_TOKENS_JSON}"
fi

gcloud run deploy "${SERVICE_NAME}" \
  --source cloud-agent \
  --project "${PROJECT_ID}" \
  --region "${REGION}" \
  --timeout 30 \
  --memory 512Mi \
  --concurrency 40 \
  --allow-unauthenticated \
  --set-env-vars "${ENV_VARS}"

echo "Deployment complete. Check /health and / (Judge Sandbox) on the Cloud Run service URL."
