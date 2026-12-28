"""Structured single-line JSON logger compatible with Google Cloud Logging."""

from __future__ import annotations

import json
import re
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

trace_id_var: ContextVar[str | None] = ContextVar("pbaa_trace_id", default=None)
project_id_var: ContextVar[str] = ContextVar("pbaa_project_id", default="local-dev")

_TRACE_ID_RE = re.compile(r"^[0-9a-fA-F]{16,32}$")


def parse_trace_header(header_value: str | None) -> str | None:
    """Extract and validate TRACE_ID from Cloud Run X-Cloud-Trace-Context."""
    if not header_value:
        return None
    trace_part = header_value.split("/", 1)[0].strip()
    if not trace_part or not _TRACE_ID_RE.fullmatch(trace_part):
        return None
    return trace_part


def log_event(
    *,
    message: str,
    stage: str,
    severity: str = "INFO",
    **fields: Any,
) -> dict[str, Any]:
    """Emit a single-line snake_case JSON log entry to stdout."""
    payload: dict[str, Any] = {
        "severity": severity.upper(),
        "message": message,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "stage": stage,
    }
    trace_id = trace_id_var.get()
    if trace_id:
        project_id = project_id_var.get()
        payload["logging.googleapis.com/trace"] = f"projects/{project_id}/traces/{trace_id}"

    for key, value in fields.items():
        payload[key] = value

    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return payload
