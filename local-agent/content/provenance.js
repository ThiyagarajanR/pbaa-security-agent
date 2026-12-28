/**
 * Provenance & Canary Lineage Tracker (PBAA_CANARY_*).
 * Tracks external_untrusted origin reads -> copy/submit flows using parentEventId
 * without storing raw user text or secrets.
 */
(() => {
  "use strict";

  const CANARY_RE = /PBAA_CANARY_[a-zA-Z0-9]+/;
  let lastCanaryReadEvent = null;

  function makeId(prefix) {
    return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
  }

  function detectOriginType(el) {
    const tagged = el?.closest?.("[data-origin]");
    if (tagged) {
      const val = tagged.getAttribute("data-origin");
      if (["user_direct", "internal_app", "external_untrusted", "redirect_chain"].includes(val)) {
        return val;
      }
    }
    return "external_untrusted";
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
    try {
      chrome.runtime.sendMessage(payload).catch?.(() => {});
    } catch {
      // Extension context may be invalidated during reload
    }
  }

  // Expose lightweight bridge on content-script isolated world for prompt_guard.js
  globalThis.__PBAA_PROVENANCE__ = {
    CANARY_RE,
    makeId,
    getLastCanaryRead: () => lastCanaryReadEvent,
    recordCanaryRead,
  };

  document.addEventListener("copy", (ev) => {
    const selection = window.getSelection()?.toString() || "";
    recordCanaryRead(ev.target, selection);
  });

  document.addEventListener(
    "submit",
    (ev) => {
      if (!lastCanaryReadEvent) return;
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
        parentEventId: lastCanaryReadEvent.eventId,
        originType: lastCanaryReadEvent.originType,
        originSource: lastCanaryReadEvent.originSource,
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
      try {
        chrome.runtime.sendMessage(payload).catch?.(() => {});
      } catch {
        // ignore
      }
    },
    true
  );

  // Initial passive scan for synthetic canary marker in untrusted containers
  const tagged = document.querySelector("[data-origin='external_untrusted']");
  if (tagged && CANARY_RE.test(tagged.textContent || "")) {
    recordCanaryRead(tagged, tagged.textContent || "");
  }
})();
