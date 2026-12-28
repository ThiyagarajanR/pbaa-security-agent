/**
 * PBAA Chrome MV3 Service Worker.
 * All chrome.* listeners are registered synchronously at the top level.
 * Zero reliance on persistent JS global variables.
 */

import {
  DEFAULT_AGENT_CONFIG,
  HEARTBEAT_ALARM_NAME,
  enqueueEscalation,
  flushQueue,
} from "./cloud_sync.js";
import { computeDomainHash, computeSbHashPrefix, generateEventId, normalizeHost } from "./crypto_utils.js";
import { getActiveRuleSet, rollbackToPreviousVersion } from "./dnr_manager.js";
import { evaluateEvent, hydrateRuleSetIndexes } from "./evaluator.js";
import {
  defaultHealth,
  getHealth,
  pushRingBuffer,
  readRingBuffer,
  recordRuleEvalLatency,
  withFailOpenTimeout,
} from "./ring_buffer.js";

const REDIRECT_KEY = "tabRedirects";

async function recordRedirectHop(tabId, url) {
  const data = await chrome.storage.session.get({ [REDIRECT_KEY]: {} });
  const map = data[REDIRECT_KEY] || {};
  const list = Array.isArray(map[tabId]) ? map[tabId] : [];
  list.push({ host: normalizeHost(url), ts: Date.now() });
  map[tabId] = list.slice(-5);
  await chrome.storage.session.set({ [REDIRECT_KEY]: map });
  return map[tabId].length;
}

async function removeTabRedirects(tabId) {
  const data = await chrome.storage.session.get({ [REDIRECT_KEY]: {} });
  const map = data[REDIRECT_KEY] || {};
  if (Object.prototype.hasOwnProperty.call(map, tabId)) {
    delete map[tabId];
    await chrome.storage.session.set({ [REDIRECT_KEY]: map });
  }
}

async function handleNavigation(details) {
  if (details.frameId !== 0) return;
  if (!details.url || (!details.url.startsWith("http://") && !details.url.startsWith("https://"))) {
    return;
  }

  const host = normalizeHost(details.url);
  if (!host) return;

  const hops = await recordRedirectHop(details.tabId, details.url);
  const [domainHash, sbPrefix, rawRuleSet] = await Promise.all([
    computeDomainHash(host),
    computeSbHashPrefix(host),
    getActiveRuleSet(),
  ]);
  const indexedRuleSet = hydrateRuleSetIndexes(rawRuleSet);

  const event = {
    eventId: generateEventId("nav"),
    parentEventId: null,
    originType: hops >= 2 ? "redirect_chain" : "user_direct",
    originSource: host,
    timestamp: new Date().toISOString(),
    domainHash,
    sbHashPrefixes: sbPrefix ? [sbPrefix] : [],
    sanitizedHost: host,
    url: details.url,
    threatCategory: "navigation",
    hasCanary: false,
    domSignals: {
      formActionMismatch: false,
      hasPasswordField: false,
      brandClaim: "",
      promptInjectionScore: 0.0,
      redirectHops: hops,
    },
  };

  const { value: evalResult } = await withFailOpenTimeout(
    () => evaluateEvent(event, indexedRuleSet),
    20,
    { verdict: "ALLOW", reason: "fail_open_timeout", evalLatencyMs: 0 }
  );

  await Promise.all([
    pushRingBuffer({
      ...event,
      verdict: evalResult.verdict,
      reason: evalResult.reason,
      ruleEvalLatencyMs: evalResult.evalLatencyMs,
    }),
    recordRuleEvalLatency(evalResult.evalLatencyMs),
  ]);

  if (evalResult.verdict === "BLOCK") {
    const blockedUrl = chrome.runtime.getURL(
      `pages/blocked.html?reason=${encodeURIComponent(evalResult.reason)}&verdict=BLOCK&ver=${encodeURIComponent(rawRuleSet.rulesVersion)}&host=${encodeURIComponent(host)}`
    );
    try {
      await chrome.tabs.update(details.tabId, { url: blockedUrl });
    } catch {
      // Tab may already be closed
    }
    return;
  }

  if (evalResult.verdict === "ALLOW_UNCERTAIN") {
    await enqueueEscalation({ ...event, localVerdict: "ALLOW_UNCERTAIN" });
    void flushQueue();
  }
}

async function handleContentSignal(message, sender) {
  const senderUrl = sender?.url || "";
  const host = normalizeHost(senderUrl);
  if (!host) return { ok: false, verdict: "ALLOW" };

  const [domainHash, sbPrefix, rawRuleSet] = await Promise.all([
    computeDomainHash(host),
    computeSbHashPrefix(host),
    getActiveRuleSet(),
  ]);
  const indexedRuleSet = hydrateRuleSetIndexes(rawRuleSet);

  const event = {
    eventId: message.eventId || generateEventId("dom"),
    parentEventId: message.parentEventId ?? null,
    originType: message.originType || "external_untrusted",
    originSource: message.originSource || host,
    timestamp: new Date().toISOString(),
    domainHash,
    sbHashPrefixes: sbPrefix ? [sbPrefix] : [],
    sanitizedHost: host,
    url: senderUrl,
    threatCategory: message.threatCategory || "dom_inspection",
    hasCanary: Boolean(message.hasCanary),
    domSignals: {
      formActionMismatch: Boolean(message.domSignals?.formActionMismatch),
      hasPasswordField: Boolean(message.domSignals?.hasPasswordField),
      brandClaim: String(message.domSignals?.brandClaim || "").slice(0, 80),
      promptInjectionScore: Number(message.domSignals?.promptInjectionScore || 0),
      hiddenTextDetected: Boolean(message.domSignals?.hiddenTextDetected),
      externalFormActionHost: normalizeHost(message.domSignals?.externalFormActionHost || ""),
    },
  };

  const { value: evalResult } = await withFailOpenTimeout(
    () => evaluateEvent(event, indexedRuleSet),
    20,
    { verdict: "ALLOW", reason: "fail_open_timeout", evalLatencyMs: 0 }
  );

  await Promise.all([
    pushRingBuffer({
      ...event,
      verdict: evalResult.verdict,
      reason: evalResult.reason,
      ruleEvalLatencyMs: evalResult.evalLatencyMs,
    }),
    recordRuleEvalLatency(evalResult.evalLatencyMs),
  ]);

  if (evalResult.verdict === "ALLOW_UNCERTAIN" || evalResult.verdict === "FLAG") {
    await enqueueEscalation({ ...event, localVerdict: evalResult.verdict });
    void flushQueue();
  }

  return {
    ok: true,
    verdict: evalResult.verdict,
    reason: evalResult.reason,
    rulesVersion: rawRuleSet.rulesVersion,
    evalLatencyMs: evalResult.evalLatencyMs,
  };
}

// --- Top-level synchronous MV3 event registrations ---

chrome.runtime.onInstalled.addListener(async () => {
  const existing = await chrome.storage.local.get(["activeRuleSet", "agentConfig"]);
  if (!existing.activeRuleSet) {
    await chrome.storage.local.set({ activeRuleSet: await getActiveRuleSet() });
  }
  if (!existing.agentConfig) {
    await chrome.storage.local.set({ agentConfig: DEFAULT_AGENT_CONFIG });
  }
  await chrome.storage.session.set({ health: defaultHealth(), ringBuffer: [], pendingQueue: [] });
  await chrome.alarms.create(HEARTBEAT_ALARM_NAME, { periodInMinutes: 0.5 });
});

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  void handleNavigation(details);
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0 && details.transitionQualifiers?.includes("server_redirect")) {
    void recordRedirectHop(details.tabId, details.url);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void removeTabRedirects(tabId);
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === HEARTBEAT_ALARM_NAME) {
    void flushQueue();
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      if (!sender || sender.id !== chrome.runtime.id) {
        sendResponse({ ok: false, error: "unauthorized_sender" });
        return;
      }

      const extensionOrigin = chrome.runtime.getURL("");
      const isExtensionPage = Boolean(sender.url?.startsWith(extensionOrigin));

      switch (message?.type) {
        case "PBAA_SIGNAL":
          sendResponse(await handleContentSignal(message, sender));
          break;
        case "PBAA_GET_STATUS": {
          if (!isExtensionPage) {
            sendResponse({ ok: false, error: "forbidden_sender" });
            break;
          }
          const [ruleSet, ringBuffer, health] = await Promise.all([
            getActiveRuleSet(),
            readRingBuffer(),
            getHealth(),
          ]);
          sendResponse({
            ok: true,
            rulesVersion: ruleSet.rulesVersion,
            blockedDomains: (ruleSet.domains || []).length,
            blockedHashes: (ruleSet.domainHashes || []).length,
            ringBufferCount: ringBuffer.length,
            recentEvents: ringBuffer.slice(-5).reverse(),
            failOpenCount: health.failOpenCount,
            lastSyncMs: health.lastSyncMs,
            lastRuleEvalLatencyMs: health.lastRuleEvalLatencyMs,
          });
          break;
        }
        case "PBAA_ROLLBACK":
          if (!isExtensionPage) {
            sendResponse({ ok: false, error: "forbidden_sender" });
            break;
          }
          sendResponse(await rollbackToPreviousVersion());
          break;
        case "PBAA_SYNC_NOW":
          if (!isExtensionPage) {
            sendResponse({ ok: false, error: "forbidden_sender" });
            break;
          }
          sendResponse(await flushQueue({ force: true }));
          break;
        default:
          sendResponse({ ok: false, error: "unknown_message_type" });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || "internal_error" });
    }
  })();
  return true; // keep channel open for async response
});
