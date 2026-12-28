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

function parseRetryAfterMs(headerValue) {
  if (!headerValue || typeof headerValue !== "string") return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return Math.min(3600000, Math.max(1000, seconds * 1000));
    }
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    const delta = dateMs - Date.now();
    return Math.min(3600000, Math.max(1000, delta));
  }
  return null;
}

async function removeBatchFromQueue(batch, storageSession) {
  if (!storageSession || !batch.length) return;
  const sentIds = new Set(batch.map((e) => e?.eventId).filter(Boolean));
  let idlessToDrop = batch.filter((e) => !e?.eventId).length;
  const latestData = await storageSession.get({ [QUEUE_KEY]: [] });
  const latestQueue = Array.isArray(latestData[QUEUE_KEY]) ? latestData[QUEUE_KEY] : [];
  const remaining = latestQueue.filter((item) => {
    if (item?.eventId && sentIds.has(item.eventId)) return false;
    if (!item?.eventId && idlessToDrop > 0) {
      idlessToDrop -= 1;
      return false;
    }
    return true;
  });
  await storageSession.set({
    [QUEUE_KEY]: remaining,
    [BACKOFF_KEY]: 0,
  });
}

let isFlushing = false;
let activeFlushPromise = null;

async function runFlush({ force = false } = {}) {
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

    if (res.status === 422) {
      // Permanently invalid payload: drop only this batch so it cannot stall the queue head-of-line.
      await removeBatchFromQueue(batch, storageSession);
      return {
        ok: false,
        error: "HTTP 422",
        droppedCount: batch.length,
      };
    }

    if (res.status === 429) {
      const retryAfterMs = parseRetryAfterMs(res.headers?.get?.("Retry-After"));
      const updatedHealth = await incrementFailOpenCount(storageSession);
      const backoffMs = retryAfterMs ?? computeJitteredBackoffMs(updatedHealth.consecutiveErrors);
      if (storageSession) {
        await storageSession.set({ [BACKOFF_KEY]: Date.now() + backoffMs });
      }
      return { ok: false, error: "HTTP 429", backoffMs };
    }

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data = await res.json();
    const verdicts = Array.isArray(data.verdicts) ? data.verdicts : [];
    const lastVerdictLatency = verdicts.length
      ? Number(verdicts[verdicts.length - 1]?.latencyMs)
      : undefined;
    const validLastLatency =
      typeof lastVerdictLatency === "number" && Number.isFinite(lastVerdictLatency) && lastVerdictLatency >= 0
        ? lastVerdictLatency
        : health.lastRuleEvalLatencyMs;

    await recordSyncSuccess(storageSession, validLastLatency);
    await removeBatchFromQueue(batch, storageSession);

    if (data.ruleDeltaPatch) {
      await applyRuleDeltaPatch(data.ruleDeltaPatch);
    }

    const blockedCount = verdicts.filter((v) => v.action === "BLOCK").length;
    if (blockedCount > 0 && globalThis.chrome?.action?.setBadgeText) {
      await chrome.action.setBadgeText({ text: "!" });
      await chrome.action.setBadgeBackgroundColor({ color: "#c5221f" });
    }

    for (const verdict of verdicts) {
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

    return { ok: true, serverRulesVersion: data.serverRulesVersion, verdictCount: verdicts.length };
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

export async function flushQueue({ force = false } = {}) {
  while (isFlushing) {
    if (force && activeFlushPromise) {
      await activeFlushPromise;
    } else {
      return { skipped: "in_flight" };
    }
  }
  isFlushing = true;
  activeFlushPromise = runFlush({ force });
  try {
    return await activeFlushPromise;
  } finally {
    isFlushing = false;
    activeFlushPromise = null;
  }
}
