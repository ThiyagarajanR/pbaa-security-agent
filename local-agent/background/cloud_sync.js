/**
 * Async cloud sync queue, jittered exponential backoff, and chrome.alarms heartbeat.
 */

import { applyRuleDeltaPatch, getActiveRuleSet } from "./dnr_manager.js";
import {
  getHealth,
  incrementFailOpenCount,
  pushRingBuffer,
  recordSyncSuccess,
} from "./ring_buffer.js";

export const HEARTBEAT_ALARM_NAME = "pbaa-heartbeat";
const QUEUE_KEY = "pendingQueue";
const BACKOFF_KEY = "syncNextAllowedMs";
const CONFIG_KEY = "agentConfig";
const MAX_QUEUE = 100;
const SYNC_TIMEOUT_MS = 6000;

export const DEFAULT_AGENT_CONFIG = Object.freeze({
  cloudEndpoint: "http://localhost:8080/verify-and-sync",
  bearerToken: "pbaa_agent_dev_local_001",
  agentId: "ext-001",
  tenantId: "org-default",
  enabled: true,
});

export async function getAgentConfig(storageLocal = globalThis.chrome?.storage?.local) {
  if (!storageLocal) return { ...DEFAULT_AGENT_CONFIG };
  const data = await storageLocal.get({ [CONFIG_KEY]: DEFAULT_AGENT_CONFIG });
  return { ...DEFAULT_AGENT_CONFIG, ...(data[CONFIG_KEY] || {}) };
}

export async function enqueueEscalation(
  event,
  storageSession = globalThis.chrome?.storage?.session
) {
  if (!storageSession) return [event];
  const data = await storageSession.get({ [QUEUE_KEY]: [] });
  const queue = Array.isArray(data[QUEUE_KEY]) ? data[QUEUE_KEY] : [];
  queue.push(event);
  if (queue.length > MAX_QUEUE) {
    queue.splice(0, queue.length - MAX_QUEUE);
  }
  await storageSession.set({ [QUEUE_KEY]: queue });
  return queue;
}

export function computeJitteredBackoffMs(consecutiveErrors) {
  const expSec = Math.min(300, Math.pow(2, Math.max(1, consecutiveErrors)) * 2);
  const jitter = 0.5 + Math.random() * 0.5;
  return Math.round(expSec * jitter * 1000);
}

export async function flushQueue({ force = false } = {}) {
  const storageSession = globalThis.chrome?.storage?.session;
  const storageLocal = globalThis.chrome?.storage?.local;
  const config = await getAgentConfig(storageLocal);
  if (!config.enabled) return { skipped: "disabled" };

  if (!force && storageSession) {
    const { [BACKOFF_KEY]: nextAllowed = 0 } = await storageSession.get({ [BACKOFF_KEY]: 0 });
    if (Date.now() < nextAllowed) {
      return { skipped: "backoff", retryAt: nextAllowed };
    }
  }

  const queueData = storageSession ? await storageSession.get({ [QUEUE_KEY]: [] }) : { pendingQueue: [] };
  const pending = Array.isArray(queueData[QUEUE_KEY]) ? queueData[QUEUE_KEY] : [];
  const batch = pending.slice(0, 20);

  const activeRuleSet = await getActiveRuleSet(storageLocal);
  const health = await getHealth(storageSession);

  const payload = {
    agentId: config.agentId,
    tenantId: config.tenantId,
    agentVersion: "0.1.0",
    rulesVersion: activeRuleSet.rulesVersion,
    health: {
      ramMb: 24.0,
      ruleEvalLatencyMs: health.lastRuleEvalLatencyMs || 0,
      queueDepth: pending.length,
      failOpenCount: health.failOpenCount,
      uptimeSec: Math.max(0, Math.round((Date.now() - health.sessionStartMs) / 1000)),
    },
    events: batch,
  };

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), SYNC_TIMEOUT_MS);

  try {
    const res = await fetch(config.cloudEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${config.bearerToken}`,
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data = await res.json();
    await recordSyncSuccess(storageSession);
    if (storageSession) {
      await storageSession.set({
        [QUEUE_KEY]: pending.slice(batch.length),
        [BACKOFF_KEY]: 0,
      });
    }

    if (data.ruleDeltaPatch) {
      await applyRuleDeltaPatch(data.ruleDeltaPatch);
    }

    const blockedCount = (data.verdicts || []).filter((v) => v.action === "BLOCK").length;
    if (blockedCount > 0 && globalThis.chrome?.action?.setBadgeText) {
      await chrome.action.setBadgeText({ text: "!" });
      await chrome.action.setBadgeBackgroundColor({ color: "#FF5C72" });
    }

    for (const verdict of data.verdicts || []) {
      await pushRingBuffer(
        {
          eventId: verdict.eventId,
          originType: "cloud_sync",
          verdict: verdict.action,
          reason: `cloud:${verdict.reason}`,
          ruleEvalLatencyMs: verdict.latencyMs || 0,
        },
        storageSession
      );
    }

    return { ok: true, serverRulesVersion: data.serverRulesVersion, verdictCount: (data.verdicts || []).length };
  } catch (err) {
    clearTimeout(timeoutId);
    const updatedHealth = await incrementFailOpenCount(storageSession);
    const backoffMs = computeJitteredBackoffMs(updatedHealth.consecutiveErrors);
    if (storageSession) {
      await storageSession.set({ [BACKOFF_KEY]: Date.now() + backoffMs });
    }
    return { ok: false, error: err?.message || "sync_failed", backoffMs };
  }
}
