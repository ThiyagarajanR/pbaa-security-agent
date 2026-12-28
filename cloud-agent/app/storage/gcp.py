"""Optional GCP storage adapter (Firestore Native + GCS NDJSON archive).

Falls back cleanly to InMemoryStore when google-cloud-* packages are unavailable
or STORAGE_BACKEND != "gcp".
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from datetime import datetime, timezone

from ..logging_utils import log_event
from ..schemas import RuleDeltaPatch, SecurityEvent
from .memory import InMemoryStore, parse_version_tuple

_SAFE_OBJECT_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_object_id(raw_id: str) -> str:
    base = os.path.basename((raw_id or "").replace("\\", "/"))
    cleaned = _SAFE_OBJECT_ID_RE.sub("_", base).strip("._-")
    return (cleaned or "unknown")[:128]


class GcpStore:
    """Best-effort Firestore + GCS backed store with in-memory read cache."""

    def __init__(
        self,
        *,
        project_id: str,
        firestore_collection: str = "pbaa_state",
        gcs_bucket_name: str = "",
        initial_version: str = "2026.12.28.1",
    ) -> None:
        self._fallback = InMemoryStore(initial_version=initial_version)
        self._firestore = None
        self._gcs_bucket = None
        self._collection = firestore_collection

        try:
            from google.cloud import firestore  # type: ignore

            self._firestore = firestore.Client(project=project_id)
            col_ref = self._firestore.collection(self._collection)
            doc = col_ref.document("meta").get()
            if doc.exists:
                data = doc.to_dict() or {}
                ver = data.get("rules_version")
                if ver:
                    self._fallback._current_version = str(ver)

            # Reload persisted patch_* documents so restarts retain learned blocks.
            reloaded_patches: list[RuleDeltaPatch] = []
            for p_doc in col_ref.stream():
                if not str(p_doc.id).startswith("patch_"):
                    continue
                try:
                    raw = p_doc.to_dict() or {}
                    reloaded_patches.append(RuleDeltaPatch.model_validate(raw))
                except Exception as exc:
                    log_event(
                        message="Skipped malformed Firestore patch document during reload",
                        stage="storage_init",
                        severity="WARNING",
                        doc_id=str(p_doc.id),
                        error=str(exc),
                    )
            if reloaded_patches:
                reloaded_patches.sort(key=lambda p: parse_version_tuple(p.new_version))
                for p in reloaded_patches:
                    self._fallback._patches.append(p)
                max_ver = reloaded_patches[-1].new_version
                if parse_version_tuple(max_ver) > parse_version_tuple(
                    self._fallback._current_version
                ):
                    self._fallback._current_version = max_ver
        except Exception as exc:  # pragma: no cover - optional cloud dep
            log_event(
                message="Firestore unavailable; using in-memory rule state",
                stage="storage_init",
                severity="WARNING",
                error=str(exc),
            )

        if gcs_bucket_name:
            try:
                from google.cloud import storage  # type: ignore

                client = storage.Client(project=project_id)
                self._gcs_bucket = client.bucket(gcs_bucket_name)
            except Exception as exc:  # pragma: no cover - optional cloud dep
                log_event(
                    message="GCS unavailable; skipping cloud telemetry archive",
                    stage="storage_init",
                    severity="WARNING",
                    error=str(exc),
                )

    def _upload_event_sync(self, blob_name: str, payload: dict) -> None:
        self._gcs_bucket.blob(blob_name).upload_from_string(
            json.dumps(payload), content_type="application/json"
        )

    def _persist_patch_sync(self, patch: RuleDeltaPatch) -> None:
        ref = self._firestore.collection(self._collection)
        ref.document("meta").set({"rules_version": patch.new_version}, merge=True)
        ref.document(f"patch_{patch.new_version}").set(patch.model_dump(by_alias=True))

    async def record_event(
        self, agent_id: str, tenant_id: str, event: SecurityEvent, verdict: str
    ) -> None:
        await self._fallback.record_event(agent_id, tenant_id, event, verdict)
        if self._gcs_bucket is not None:  # pragma: no cover
            try:
                date_prefix = datetime.now(timezone.utc).strftime("%Y/%m/%d")
                safe_tenant = _safe_object_id(tenant_id)
                safe_event = _safe_object_id(event.event_id)
                blob_name = f"telemetry/{date_prefix}/{safe_tenant}/{safe_event}.json"
                payload = {
                    "agent_id": agent_id,
                    "tenant_id": tenant_id,
                    "event_id": event.event_id,
                    "parent_event_id": event.parent_event_id,
                    "domain_hash": event.domain_hash,
                    "verdict": verdict,
                    "timestamp": event.timestamp,
                }
                await asyncio.to_thread(self._upload_event_sync, blob_name, payload)
            except Exception as exc:
                log_event(
                    message="Failed to archive telemetry event to GCS",
                    stage="storage_write",
                    severity="WARNING",
                    event_id=event.event_id,
                    tenant_id=tenant_id,
                    error=str(exc),
                )

    async def query_by_domain_hash(
        self, domain_hash: str, *, tenant_id: str, limit: int = 20
    ) -> list[dict]:
        return await self._fallback.query_by_domain_hash(
            domain_hash, tenant_id=tenant_id, limit=limit
        )

    async def query_recent_cluster(
        self, origin_source: str, *, tenant_id: str, limit: int = 20
    ) -> list[dict]:
        return await self._fallback.query_recent_cluster(
            origin_source, tenant_id=tenant_id, limit=limit
        )

    async def get_current_version(self) -> str:
        return await self._fallback.get_current_version()

    async def get_delta_since(self, client_version: str) -> RuleDeltaPatch | None:
        return await self._fallback.get_delta_since(client_version)

    async def get_known_blocked_hashes(self) -> set[str]:
        return await self._fallback.get_known_blocked_hashes()

    async def commit_patch(
        self,
        *,
        add_domain_hashes: list[str],
        add_domains: list[str],
        add_regex: list[dict],
        remove_rule_ids: list[str] | None = None,
    ) -> RuleDeltaPatch:
        patch = await self._fallback.commit_patch(
            add_domain_hashes=add_domain_hashes,
            add_domains=add_domains,
            add_regex=add_regex,
            remove_rule_ids=remove_rule_ids,
        )
        if self._firestore is not None:  # pragma: no cover
            try:
                await asyncio.to_thread(self._persist_patch_sync, patch)
            except Exception as exc:
                log_event(
                    message="Failed to persist rule patch to Firestore",
                    stage="storage_write",
                    severity="WARNING",
                    patch_id=patch.patch_id,
                    new_version=patch.new_version,
                    error=str(exc),
                )
        return patch
