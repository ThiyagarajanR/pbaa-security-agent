/**
 * Bounded 300-entry circular ring buffer + fail-open timeout guard in chrome.storage.session.
 */

export const MAX_RING_BUFFER = 300;
const RING_KEY = "ringBuffer";
const HEALTH_KEY = "health";

export function defaultHealth() {
  return {
    failOpenCount: 0,
    sessionStartMs: Date.now(),
    lastSyncMs: null,
    consecutiveErrors: 0,
    lastRuleEvalLatencyMs: 0,
  };
}

export function sanitizeAuditRecord(entry) {
  // Never store raw chat text, form values, query strings, or PII
  return {
    eventId: String(entry.eventId || ""),
    parentEventId: entry.parentEventId ?? null,
    originType: String(entry.originType || "user_direct"),
    domainHash: String(entry.domainHash || ""),
    verdict: String(entry.verdict || "ALLOW"),
    reason: String(entry.reason || ""),
    ruleEvalLatencyMs: Number(entry.ruleEvalLatencyMs || 0),
    hasCanary: Boolean(entry.hasCanary),
    timestamp: entry.timestamp || new Date().toISOString(),
  };
}

export async function pushRingBuffer(entry, storageSession = globalThis.chrome?.storage?.session) {
  const clean = sanitizeAuditRecord(entry);
  if (!storageSession) return [clean];
  const data = await storageSession.get({ [RING_KEY]: [] });
  const buf = Array.isArray(data[RING_KEY]) ? data[RING_KEY] : [];
  buf.push(clean);
  if (buf.length > MAX_RING_BUFFER) {
    buf.splice(0, buf.length - MAX_RING_BUFFER);
  }
  await storageSession.set({ [RING_KEY]: buf });
  return buf;
}

export async function readRingBuffer(storageSession = globalThis.chrome?.storage?.session) {
  if (!storageSession) return [];
  const data = await storageSession.get({ [RING_KEY]: [] });
  return Array.isArray(data[RING_KEY]) ? data[RING_KEY] : [];
}

export async function getHealth(storageSession = globalThis.chrome?.storage?.session) {
  if (!storageSession) return defaultHealth();
  const data = await storageSession.get({ [HEALTH_KEY]: defaultHealth() });
  return { ...defaultHealth(), ...(data[HEALTH_KEY] || {}) };
}

export async function incrementFailOpenCount(storageSession = globalThis.chrome?.storage?.session) {
  const health = await getHealth(storageSession);
  health.failOpenCount += 1;
  health.consecutiveErrors += 1;
  if (storageSession) {
    await storageSession.set({ [HEALTH_KEY]: health });
  }
  return health;
}

export async function recordRuleEvalLatency(
  latencyMs,
  storageSession = globalThis.chrome?.storage?.session
) {
  const numeric = Number(latencyMs);
  if (!Number.isFinite(numeric) || numeric < 0) return null;
  const health = await getHealth(storageSession);
  health.lastRuleEvalLatencyMs = Number(numeric.toFixed(3));
  if (storageSession) {
    await storageSession.set({ [HEALTH_KEY]: health });
  }
  return health;
}

export async function recordSyncSuccess(
  storageSession = globalThis.chrome?.storage?.session,
  lastRuleEvalLatencyMs = undefined
) {
  const health = await getHealth(storageSession);
  health.lastSyncMs = Date.now();
  health.consecutiveErrors = 0;
  if (typeof lastRuleEvalLatencyMs === "number" && Number.isFinite(lastRuleEvalLatencyMs) && lastRuleEvalLatencyMs >= 0) {
    health.lastRuleEvalLatencyMs = Number(lastRuleEvalLatencyMs.toFixed(3));
  }
  if (storageSession) {
    await storageSession.set({ [HEALTH_KEY]: health });
  }
  return health;
}

export async function withFailOpenTimeout(
  fn,
  timeoutMs,
  fallbackValue,
  storageSession = globalThis.chrome?.storage?.session
) {
  let timerId;
  const timeoutPromise = new Promise((_, reject) => {
    timerId = setTimeout(() => reject(new Error("pbaa_fail_open_timeout")), timeoutMs);
  });
  try {
    const result = await Promise.race([Promise.resolve().then(fn), timeoutPromise]);
    clearTimeout(timerId);
    return { value: result, failedOpen: false };
  } catch {
    clearTimeout(timerId);
    await incrementFailOpenCount(storageSession);
    return { value: fallbackValue, failedOpen: true };
  }
}
