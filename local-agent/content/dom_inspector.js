/**
 * Throttled DOM phishing & hidden prompt-injection inspector.
 * Runs at document_idle; MutationObserver debounced 250ms, capped at 5 scans per page.
 */
(() => {
  "use strict";

  const MAX_SCANS = 5;
  const DEBOUNCE_MS = 250;
  let scanCount = 0;
  let debounceTimer = null;

  const HIDDEN_DIRECTIVE_RE =
    /(ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)|disregard\s+system|reveal\s+(your\s+)?(system\s+prompt|api\s*key|secret)|verdict\s*[:=]\s*allow)/i;

  function registrableDomain(hostname) {
    const parts = (hostname || "").toLowerCase().split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    return parts.slice(-2).join(".");
  }

  function detectHiddenDirectives() {
    const candidates = document.querySelectorAll(
      '[style*="display:none"], [style*="display: none"], [style*="opacity:0"], [style*="opacity: 0"], [style*="font-size:0"], [hidden]'
    );
    const limit = Math.min(candidates.length, 40);
    for (let i = 0; i < limit; i++) {
      const text = (candidates[i].textContent || "").slice(0, 500);
      if (HIDDEN_DIRECTIVE_RE.test(text)) {
        return { detected: true, score: 0.72 };
      }
    }
    return { detected: false, score: 0.0 };
  }

  function inspectDom() {
    if (scanCount >= MAX_SCANS) return;
    scanCount += 1;

    const currentHost = window.location.hostname.toLowerCase();
    const currentReg = registrableDomain(currentHost);
    const forms = document.querySelectorAll("form");
    let formActionMismatch = false;
    let hasPasswordField = false;
    let externalFormActionHost = "";

    for (let i = 0; i < Math.min(forms.length, 20); i++) {
      const form = forms[i];
      if (form.querySelector('input[type="password"]')) {
        hasPasswordField = true;
      }
      const rawAction = form.getAttribute("action");
      if (!rawAction) continue;
      try {
        const target = new URL(rawAction, window.location.href);
        if (target.protocol.startsWith("http")) {
          const actionReg = registrableDomain(target.hostname);
          if (actionReg && currentReg && actionReg !== currentReg) {
            formActionMismatch = true;
            externalFormActionHost = target.hostname;
          }
        }
      } catch {
        // Ignore unparseable form actions
      }
    }

    const ogSite = document.querySelector('meta[property="og:site_name"]')?.getAttribute("content") || "";
    const brandClaim = (ogSite || document.title || "").replace(/\s+/g, " ").trim().slice(0, 80);
    const hidden = detectHiddenDirectives();

    if (!formActionMismatch && !hidden.detected) return;

    const payload = {
      type: "PBAA_SIGNAL",
      eventId: globalThis.__PBAA_PROVENANCE__?.makeId?.("dom") || `dom-${Date.now()}`,
      parentEventId: globalThis.__PBAA_PROVENANCE__?.getLastCanaryRead?.()?.eventId || null,
      originType: "external_untrusted",
      originSource: window.location.origin,
      host: currentHost,
      threatCategory: formActionMismatch ? "phishing" : "prompt_injection",
      hasCanary: false,
      domSignals: {
        formActionMismatch,
        hasPasswordField,
        brandClaim,
        promptInjectionScore: hidden.score,
        hiddenTextDetected: hidden.detected,
        externalFormActionHost,
      },
    };

    try {
      chrome.runtime.sendMessage(payload).catch?.(() => {});
    } catch {
      // ignore if extension reloaded
    }
  }

  inspectDom();

  const observer = new MutationObserver(() => {
    if (scanCount >= MAX_SCANS) {
      observer.disconnect();
      return;
    }
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      requestAnimationFrame(inspectDom);
    }, DEBOUNCE_MS);
  });

  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
  }
})();
