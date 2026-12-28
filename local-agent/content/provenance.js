/**
 * Provenance & Canary Lineage Tracker (PBAA_CANARY_*).
 * Tracks external_untrusted origin reads -> copy/submit flows using parentEventId
 * without storing raw user text or secrets.
 */
(() => {
  "use strict";

  const CANARY_RE = /PBAA_CANARY_[a-zA-Z0-9]+/;
  const CANARY_TTL_MS = 5 * 60 * 1000;
  let lastCanaryReadEvent = null;
  let lastRulesVersion = "";

  function makeId(prefix) {
    return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
  }

  function getLastCanaryRead() {
    if (!lastCanaryReadEvent) return null;
    if (Date.now() - lastCanaryReadEvent.recordedAtMs > CANARY_TTL_MS) {
      lastCanaryReadEvent = null;
      return null;
    }
    return lastCanaryReadEvent;
  }

  function detectOriginType(el) {
    const tagged = el?.closest?.("[data-origin]");
    if (tagged) {
      const val = tagged.getAttribute("data-origin");
      // Never blindly trust page-controlled [data-origin="internal_app"] or "user_direct".
      if (val === "external_untrusted" || val === "redirect_chain") {
        return val;
      }
    }
    return "external_untrusted";
  }

  async function sendSignal(payload) {
    try {
      const res = await chrome.runtime.sendMessage(payload);
      if (res?.ok && res.rulesVersion) {
        lastRulesVersion = res.rulesVersion;
      }
      return res || null;
    } catch {
      // Extension context may be invalidated during reload
      return null;
    }
  }

  function recordCanaryRead(target, text) {
    if (!CANARY_RE.test(text || "")) return;
    const eventId = makeId("read");
    const originType = detectOriginType(target);
    lastCanaryReadEvent = {
      eventId,
      originType,
      originSource: window.location.origin,
      timestamp: new Date().toISOString(),
      recordedAtMs: Date.now(),
    };
    const payload = {
      type: "PBAA_SIGNAL",
      eventId,
      parentEventId: null,
      originType,
      originSource: window.location.origin,
      host: window.location.hostname,
      threatCategory: "canary_read",
      hasCanary: true,
      domSignals: {
        formActionMismatch: false,
        hasPasswordField: false,
        brandClaim: "",
        promptInjectionScore: 0.3,
      },
    };
    console.info("[PBAA provenance] canary read observed", payload);
    void sendSignal(payload).then((res) => {
      if (res?.ok && res.rulesVersion) {
        console.info("[PBAA provenance] checked with saved rules", res.rulesVersion);
      }
    });
  }

  // Expose lightweight bridge on content-script isolated world for prompt_guard.js
  globalThis.__PBAA_PROVENANCE__ = {
    CANARY_RE,
    makeId,
    getLastCanaryRead,
    getLastRulesVersion: () => lastRulesVersion,
    recordCanaryRead,
  };

  document.addEventListener("copy", (ev) => {
    const selection = window.getSelection()?.toString() || "";
    recordCanaryRead(ev.target, selection);
  });

  document.addEventListener(
    "submit",
    (ev) => {
      const priorRead = getLastCanaryRead();
      if (!priorRead) return;
      const eventId = makeId("egress");
      const form = ev.target;
      let actionHost = window.location.hostname;
      try {
        if (form?.action) actionHost = new URL(form.action, window.location.href).hostname;
      } catch {
        // ignore invalid action
      }
      const mismatch = actionHost !== window.location.hostname;
      const payload = {
        type: "PBAA_SIGNAL",
        eventId,
        parentEventId: priorRead.eventId,
        originType: priorRead.originType,
        originSource: priorRead.originSource,
        host: window.location.hostname,
        threatCategory: "canary_egress",
        hasCanary: true,
        domSignals: {
          formActionMismatch: mismatch,
          hasPasswordField: Boolean(form?.querySelector?.('input[type="password"]')),
          brandClaim: "",
          promptInjectionScore: 0.5,
          externalFormActionHost: mismatch ? actionHost : "",
        },
      };
      console.info("[PBAA provenance] linked canary egress", payload);
      void sendSignal(payload).then((res) => {
        if (res?.ok && res.verdict === "BLOCK") {
          console.warn("[PBAA provenance] blocked by saved rules", res.rulesVersion || lastRulesVersion);
        }
      });
    },
    true
  );

  // Initial passive scan for synthetic canary marker in untrusted containers
  const tagged = document.querySelector("[data-origin='external_untrusted']");
  if (tagged && CANARY_RE.test(tagged.textContent || "")) {
    recordCanaryRead(tagged, tagged.textContent || "");
  }
})();
