#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BRAIN_DIR="${ROOT}/brain-service"
UVICORN_BIN="${ROOT}/cloud-agent/.venv/bin/uvicorn"
BRAIN_PORT="${BRAIN_PORT:-8090}"
export BRAIN_DATA_DIR="${BRAIN_DATA_DIR:-${ROOT}/local_data}"

if [[ ! -x "${UVICORN_BIN}" ]]; then
  echo "Error: uvicorn not found at ${UVICORN_BIN}." >&2
  exit 1
fi

if [[ ! -d "${BRAIN_DIR}/app" ]]; then
  echo "Error: brain-service app directory not found at ${BRAIN_DIR}/app." >&2
  exit 1
fi

mkdir -p "${BRAIN_DATA_DIR}"
cd "${BRAIN_DIR}"

echo "Starting brain-service on http://127.0.0.1:${BRAIN_PORT} (BRAIN_DATA_DIR=${BRAIN_DATA_DIR})..."
exec "${UVICORN_BIN}" app.main:app --host 127.0.0.1 --port "${BRAIN_PORT}"
