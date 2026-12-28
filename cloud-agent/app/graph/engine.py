"""Bounded async state graph runner (max_hops <= 2, hard per-event deadline)."""

from __future__ import annotations

import asyncio
import time

from ..config import Settings
from ..logging_utils import log_event
from ..schemas import EventVerdict, SecurityEvent
from ..storage.base import TelemetryStore
from .context_node import ContextNode
from .corroboration_node import CorroborationNode
from .gemini_node import GeminiVerifyNode
from .reputation_node import ReputationNode, ReputationResult


class GraphEngine:
    """Executes Context -> Reputation -> Gemini Verify -> Corroboration (capped at max_hops)."""

    def __init__(
        self,
        settings: Settings,
        store: TelemetryStore,
        *,
        context_node: ContextNode | None = None,
        reputation_node: ReputationNode | None = None,
        gemini_node: GeminiVerifyNode | None = None,
        corroboration_node: CorroborationNode | None = None,
    ) -> None:
        self.max_hops = min(settings.graph_max_hops, 2)
        self.deadline_sec = settings.graph_event_deadline_sec
        self.store = store
        self.context_node = context_node or ContextNode()
        self.reputation_node = reputation_node or ReputationNode(settings)
        self.gemini_node = gemini_node or GeminiVerifyNode(settings)
        self.corroboration_node = corroboration_node or CorroborationNode(store)

    async def evaluate_event(
        self,
        *,
        event: SecurityEvent,
        agent_id: str,
        tenant_id: str,
        rules_version: str,
    ) -> EventVerdict:
        started = time.perf_counter()
        trace: list[dict] = []
        context = self.context_node.evaluate(event)

        async def _run_graph() -> EventVerdict:
            nonlocal trace
            # Node 1: Context
            t0 = time.perf_counter()
            trace.append(
                {
                    "node": "context",
                    "hop": 0,
                    "score": context.score,
                    "threatCategory": context.threat_category,
                    "ms": round((time.perf_counter() - t0) * 1000, 1),
                }
            )
            log_event(
                message="Graph node executed: context",
                stage="graph_node",
                node_name="context",
                hop_count=0,
                event_id=event.event_id,
                agent_id=agent_id,
                score=context.score,
            )

            # Fast path 1: Protected anchor allowlist
            if context.is_protected:
                return EventVerdict(
                    event_id=event.event_id,
                    action="ALLOW",
                    confidence=0.98,
                    hop_count=0,
                    reason=context.reasons[0] if context.reasons else "Protected domain allowlist.",
                    reputation_status="SKIPPED",
                    latency_ms=int((time.perf_counter() - started) * 1000),
                    trace=trace,
                )

            # Fast path 2: High-confidence deterministic block (>= 0.92)
            if context.score >= 0.92:
                return EventVerdict(
                    event_id=event.event_id,
                    action="BLOCK",
                    confidence=round(min(0.99, context.score), 2),
                    hop_count=0,
                    reason="; ".join(context.reasons)[:500],
                    reputation_status="SKIPPED",
                    latency_ms=int((time.perf_counter() - started) * 1000),
                    trace=trace,
                )

            # Node 2: Reputation lookup (bounded timeout inside ReputationNode)
            t_rep = time.perf_counter()
            rep: ReputationResult = await self.reputation_node.lookup(event)
            rep_ms = round((time.perf_counter() - t_rep) * 1000, 1)
            trace.append(
                {
                    "node": "reputation",
                    "hop": 0,
                    "status": rep.status,
                    "source": rep.source,
                    "ms": rep_ms,
                }
            )
            log_event(
                message="Graph node executed: reputation",
                stage="graph_node",
                node_name="reputation",
                hop_count=0,
                event_id=event.event_id,
                agent_id=agent_id,
                reputation_status=rep.status,
                latency_ms=rep_ms,
            )

            if rep.status == "MALICIOUS":
                return EventVerdict(
                    event_id=event.event_id,
                    action="BLOCK",
                    confidence=0.96,
                    hop_count=1,
                    reason=rep.detail or "Reputation provider flagged domain as malicious.",
                    reputation_status=rep.status,
                    latency_ms=int((time.perf_counter() - started) * 1000),
                    trace=trace,
                )

            # Node 3: Gemini Verify (Hop 1)
            hop_count = 1
            t_llm = time.perf_counter()
            output, mode = await self.gemini_node.verify(event, context, rep, fleet_signals=None)
            llm_ms = round((time.perf_counter() - t_llm) * 1000, 1)
            trace.append(
                {
                    "node": "gemini_verify",
                    "hop": hop_count,
                    "mode": mode,
                    "action": output.action,
                    "confidence": output.confidence,
                    "ms": llm_ms,
                }
            )
            log_event(
                message="Graph node executed: gemini_verify",
                stage="graph_node",
                node_name="gemini_verify",
                hop_count=hop_count,
                event_id=event.event_id,
                agent_id=agent_id,
                mode=mode,
                verdict=output.action,
                confidence=output.confidence,
                latency_ms=llm_ms,
            )

            # Node 4: Corroboration retry (Hop 2 only when confidence < 0.75 & deadline headroom > 2.5s)
            elapsed = time.perf_counter() - started
            remaining = self.deadline_sec - elapsed
            if output.confidence < 0.75 and hop_count < self.max_hops and remaining > 2.5:
                hop_count += 1
                t_cor = time.perf_counter()
                fleet_signals = await self.corroboration_node.corroborate(
                    event, tenant_id=tenant_id
                )
                cor_ms = round((time.perf_counter() - t_cor) * 1000, 1)
                trace.append(
                    {
                        "node": "corroboration",
                        "hop": hop_count,
                        "fleet": fleet_signals,
                        "ms": cor_ms,
                    }
                )
                log_event(
                    message="Graph node executed: corroboration",
                    stage="graph_node",
                    node_name="corroboration",
                    hop_count=hop_count,
                    event_id=event.event_id,
                    agent_id=agent_id,
                    prior_blocks=fleet_signals.get("prior_blocks", 0),
                    latency_ms=cor_ms,
                )

                t_llm2 = time.perf_counter()
                output, mode = await self.gemini_node.verify(
                    event, context, rep, fleet_signals=fleet_signals
                )
                llm2_ms = round((time.perf_counter() - t_llm2) * 1000, 1)
                trace.append(
                    {
                        "node": "gemini_verify_retry",
                        "hop": hop_count,
                        "mode": mode,
                        "action": output.action,
                        "confidence": output.confidence,
                        "ms": llm2_ms,
                    }
                )
                log_event(
                    message="Graph node executed: gemini_verify_retry",
                    stage="graph_node",
                    node_name="gemini_verify_retry",
                    hop_count=hop_count,
                    event_id=event.event_id,
                    agent_id=agent_id,
                    mode=mode,
                    verdict=output.action,
                    confidence=output.confidence,
                    latency_ms=llm2_ms,
                )

            return EventVerdict(
                event_id=event.event_id,
                action=output.action,
                confidence=output.confidence,
                hop_count=hop_count,
                reason=output.reason,
                reputation_status=rep.status,
                latency_ms=int((time.perf_counter() - started) * 1000),
                trace=trace,
            )

        try:
            verdict = await asyncio.wait_for(_run_graph(), timeout=self.deadline_sec)
        except asyncio.TimeoutError:
            if context.score >= 0.80:
                fallback_action = "BLOCK"
                fallback_confidence = 0.85
            elif context.score >= 0.40:
                fallback_action = "FLAG"
                fallback_confidence = 0.60
            else:
                fallback_action = "ALLOW"
                fallback_confidence = 0.55
            verdict = EventVerdict(
                event_id=event.event_id,
                action=fallback_action,  # type: ignore[arg-type]
                confidence=fallback_confidence,
                hop_count=min(self.max_hops, max(1, len(trace))),
                reason="Graph deadline exceeded; returned deterministic safe fallback.",
                timeout_fallback=True,
                reputation_status="UNKNOWN",
                latency_ms=int((time.perf_counter() - started) * 1000),
                trace=trace,
            )
            log_event(
                message="Graph deadline exceeded; applied deterministic fallback",
                stage="graph_node",
                severity="WARNING",
                event_id=event.event_id,
                agent_id=agent_id,
                timeout_fallback=True,
                verdict=verdict.action,
                hop_count=verdict.hop_count,
                latency_ms=verdict.latency_ms,
            )

        await self.store.record_event(agent_id, tenant_id, event, verdict.action)
        log_event(
            message="Event verdict finalized",
            stage="decision",
            severity="NOTICE" if verdict.action == "BLOCK" else "INFO",
            agent_id=agent_id,
            tenant_id=tenant_id,
            rule_set_version=rules_version,
            event_id=event.event_id,
            parent_event_id=event.parent_event_id,
            domain_hash=event.domain_hash,
            threat_category=event.threat_category,
            verdict=verdict.action,
            hop_count=verdict.hop_count,
            confidence=verdict.confidence,
            latency_ms=verdict.latency_ms,
        )
        return verdict
