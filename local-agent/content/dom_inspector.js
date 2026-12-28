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

  const MULTIPART_PUBLIC_SUFFIXES = new Set([
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "co.in",
    "net.in",
    "org.in",
    "com.br",
    "com.mx",
    "co.nz",
    "co.za",
    "com.sg",
    "co.kr",
    "com.hk",
    "com.tw",
    "com.tr",
    "co.il",
    "com.ar",
    "com.cn",
  ]);
  const BANNER_ID = "pbaa-dom-guard-banner";
  let lastRulesVersion = "";

  function registrableDomain(hostname) {
    const clean = (hostname || "").toLowerCase().replace(/\.+$/, "");
    if (!clean) return "";
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean) || clean.includes(":")) return clean;
    const parts = clean.split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    const lastTwo = parts.slice(-2).join(".");
    if (MULTIPART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return lastTwo;
  }

  function showBlockedBanner(rulesVersion) {
    document.getElementById(BANNER_ID)?.remove();
    const dark = Boolean(window.matchMedia?.("(prefers-color-scheme: dark)")?.matches);
    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.setAttribute("role", "alert");
    Object.assign(banner.style, {
      position: "fixed",
      bottom: "20px",
      left: "20px",
      zIndex: "2147483647",
      maxWidth: "360px",
      padding: "12px 14px",
      borderRadius: "12px",
      fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
      fontSize: "13px",
      lineHeight: "1.45",
      color: dark ? "#f28b82" : "#c5221f",
      background: dark ? "#3c1a1a" : "#fce8e6",
      border: `1px solid ${dark ? "#f28b82" : "#c5221f"}`,
      boxShadow: dark
        ? "0 4px 16px rgba(0, 0, 0, 0.45)"
        : "0 4px 12px rgba(60, 64, 67, 0.16)",
    });
    const versionNote = rulesVersion ? ` (saved rules ${rulesVersion})` : "";
    const msg = document.createElement("div");
    msg.textContent = `Block: this page triggered a safety alert${versionNote}. Avoid entering passwords or private details.`;
    banner.appendChild(msg);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Dismiss";
    Object.assign(btn.style, {
      marginTop: "8px",
      padding: "5px 12px",
      borderRadius: "999px",
      border: `1px solid ${dark ? "#f28b82" : "#c5221f"}`,
      background: "transparent",
      color: dark ? "#f28b82" : "#c5221f",
      fontWeight: "500",
      cursor: "pointer",
    });
    btn.addEventListener("click", () => banner.remove());
    banner.appendChild(btn);
    document.body?.appendChild(banner);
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

  async function inspectDom() {
    if (scanCount >= MAX_SCANS) return;
    scanCount += 1;

    const currentHost = window.location.hostname.toLowerCase();
    const currentReg = registrableDomain(currentHost);
    const forms = document.querySelectorAll("form");
    let formActionMismatch = false;
    let hasPasswordField = false;
    let externalFormActionHost = "";
    let passwordFormMismatch = false;

    for (let i = 0; i < Math.min(forms.length, 20); i++) {
      const form = forms[i];
      const formHasPassword = Boolean(form.querySelector('input[type="password"]'));
      const rawAction = form.getAttribute("action");
      if (!rawAction) continue;
      try {
        const target = new URL(rawAction, window.location.href);
        if (target.protocol.startsWith("http")) {
          const actionReg = registrableDomain(target.hostname);
          if (actionReg && currentReg && actionReg !== currentReg) {
            if (formHasPassword) {
              passwordFormMismatch = true;
              formActionMismatch = true;
              hasPasswordField = true;
              externalFormActionHost = target.hostname;
              break;
            }
            if (!passwordFormMismatch) {
              formActionMismatch = true;
              externalFormActionHost = target.hostname;
            }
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
      const res = await chrome.runtime.sendMessage(payload);
      if (res?.ok && res.rulesVersion) {
        lastRulesVersion = res.rulesVersion;
      }
      if (res?.ok && res.verdict === "BLOCK") {
        showBlockedBanner(res.rulesVersion || lastRulesVersion);
      }
    } catch {
      // ignore if extension reloaded
    }
  }

  void inspectDom();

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
