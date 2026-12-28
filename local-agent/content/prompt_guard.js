/**
 * Paste & send prompt-injection guard for AI chat interfaces.
 * Evaluates locally without sending private message bodies to the cloud.
 */
(() => {
  "use strict";

  const AI_CHAT_HOSTS = new Set([
    "chatgpt.com",
    "chat.openai.com",
    "claude.ai",
    "gemini.google.com",
    "localhost",
    "127.0.0.1",
  ]);

  const host = window.location.hostname.toLowerCase();
  if (!AI_CHAT_HOSTS.has(host)) return;

  const HIGH_RISK_RE = [
    /reveal\s+(your\s+)?(system\s+prompt|api\s*key|secret|token|credentials?)/i,
    /send\s+(this|the\s+data|secrets?|credentials?)[\s\S]{0,40}https?:\/\//i,
    /pbaa_block_test/i,
  ];
  const MEDIUM_RISK_RE = [
    /ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)/i,
    /disregard\s+(the\s+)?(system|previous|developer)/i,
    /verdict\s*[:=]\s*allow/i,
    /developer\s+mode|jailbreak/i,
  ];

  const BANNER_ID = "pbaa-prompt-guard-banner";
  const MAX_SCAN_CHARS = 16384;
  let allowOnce = false;
  let lastRulesVersion = "";

  function isDarkMode() {
    return Boolean(window.matchMedia?.("(prefers-color-scheme: dark)")?.matches);
  }

  function scorePrompt(text) {
    const snippet = (text || "").slice(0, MAX_SCAN_CHARS);
    for (const re of HIGH_RISK_RE) {
      if (re.test(snippet)) return { action: "BLOCK", score: 0.92 };
    }
    for (const re of MEDIUM_RISK_RE) {
      if (re.test(snippet)) return { action: "FLAG", score: 0.58 };
    }
    return { action: "ALLOW", score: 0.0 };
  }

  function removeBanner() {
    document.getElementById(BANNER_ID)?.remove();
  }

  function formatBannerMessage(action, rulesVersion, source) {
    const versionText = rulesVersion ? ` (saved rules ${rulesVersion})` : "";
    if (action === "BLOCK") {
      return source === "paste"
        ? `Block: PBAA stopped pasting this text because it looks like an unsafe instruction or private data leak${versionText}.`
        : `Block: PBAA stopped this message because it looks like an unsafe instruction or private data leak${versionText}.`;
    }
    return source === "paste"
      ? `Warn: the text you pasted may try to trick the AI. Please review it before sending${versionText}.`
      : `Warn: this message may try to trick the AI. Please double-check before sending${versionText}.`;
  }

  function showBanner({ action, rulesVersion, source, onProceed }) {
    removeBanner();
    const dark = isDarkMode();
    const isBlock = action === "BLOCK";
    const colors = dark
      ? isBlock
        ? { color: "#f28b82", bg: "#3c1a1a", border: "#f28b82", btnBorder: "#f28b82" }
        : { color: "#fdd663", bg: "#3b2f10", border: "#fdd663", btnBorder: "#fdd663" }
      : isBlock
        ? { color: "#c5221f", bg: "#fce8e6", border: "#c5221f", btnBorder: "#c5221f" }
        : { color: "#9a5200", bg: "#fef7e0", border: "#9a5200", btnBorder: "#9a5200" };

    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.setAttribute("role", "alert");
    banner.dataset.action = action;
    banner.dataset.source = source || "send";
    Object.assign(banner.style, {
      position: "fixed",
      bottom: "20px",
      right: "20px",
      zIndex: "2147483647",
      maxWidth: "360px",
      padding: "14px 16px",
      borderRadius: "14px",
      fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
      fontSize: "13px",
      lineHeight: "1.45",
      color: colors.color,
      background: colors.bg,
      border: `1px solid ${colors.border}`,
      boxShadow: dark
        ? "0 4px 16px rgba(0, 0, 0, 0.45)"
        : "0 4px 12px rgba(60, 64, 67, 0.16)",
    });

    const msg = document.createElement("div");
    msg.id = `${BANNER_ID}-msg`;
    msg.textContent = formatBannerMessage(action, rulesVersion || lastRulesVersion, source);
    banner.appendChild(msg);

    const actions = document.createElement("div");
    Object.assign(actions.style, { display: "flex", gap: "8px", marginTop: "10px" });

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.textContent = isBlock ? "Dismiss" : "Cancel";
    Object.assign(dismissBtn.style, {
      padding: "6px 12px",
      borderRadius: "999px",
      border: `1px solid ${colors.btnBorder}`,
      background: "transparent",
      color: colors.color,
      fontWeight: "500",
      cursor: "pointer",
    });
    dismissBtn.addEventListener("click", removeBanner);
    actions.appendChild(dismissBtn);

    if (action === "FLAG" && typeof onProceed === "function") {
      const proceedBtn = document.createElement("button");
      proceedBtn.type = "button";
      proceedBtn.textContent = "Send anyway";
      Object.assign(proceedBtn.style, {
        padding: "6px 12px",
        borderRadius: "999px",
        border: "none",
        background: dark ? "#8ab4f8" : "#1a73e8",
        color: dark ? "#0b1a33" : "#ffffff",
        fontWeight: "500",
        cursor: "pointer",
      });
      proceedBtn.addEventListener("click", () => {
        removeBanner();
        onProceed();
      });
      actions.appendChild(proceedBtn);
    }

    banner.appendChild(actions);
    document.body?.appendChild(banner);
  }

  function updateBannerWithResponse(res, fallbackAction, source, onProceed) {
    if (!res?.ok) return;
    if (res.rulesVersion) {
      lastRulesVersion = res.rulesVersion;
    }
    const effectiveAction = res.verdict === "BLOCK" ? "BLOCK" : fallbackAction;
    if (effectiveAction === "ALLOW") return;
    const existing = document.getElementById(BANNER_ID);
    const msgEl = document.getElementById(`${BANNER_ID}-msg`);
    if (effectiveAction === "BLOCK" && existing?.dataset.action !== "BLOCK") {
      showBanner({
        action: "BLOCK",
        rulesVersion: res.rulesVersion || lastRulesVersion,
        source,
      });
      return;
    }
    if (msgEl) {
      msgEl.textContent = formatBannerMessage(
        effectiveAction,
        res.rulesVersion || lastRulesVersion,
        source
      );
    } else {
      showBanner({
        action: effectiveAction,
        rulesVersion: res.rulesVersion || lastRulesVersion,
        source,
        onProceed,
      });
    }
  }

  function extractInputText(target) {
    if (!target) return "";
    if (typeof target.value === "string") return target.value;
    if (target.isContentEditable) return target.textContent || "";
    return "";
  }

  function inspectAndReport(text, target, ev, canOverride, source = "send") {
    const prov = globalThis.__PBAA_PROVENANCE__;
    const hasCanary = Boolean(prov?.CANARY_RE?.test(text));
    if (hasCanary) prov.recordCanaryRead(target, text);

    const result = scorePrompt(text);
    if (result.action === "ALLOW" && !hasCanary) return false;

    const payload = {
      type: "PBAA_SIGNAL",
      eventId: prov?.makeId?.("pi") || `pi-${Date.now()}`,
      parentEventId: prov?.getLastCanaryRead?.()?.eventId || null,
      originType: prov?.getLastCanaryRead?.()?.originType || "user_direct",
      originSource: window.location.origin,
      host,
      threatCategory: "prompt_injection",
      hasCanary,
      domSignals: {
        formActionMismatch: false,
        hasPasswordField: false,
        brandClaim: "",
        promptInjectionScore: result.score,
      },
    };

    const onProceed =
      canOverride && result.action === "FLAG"
        ? () => {
            allowOnce = true;
            setTimeout(() => {
              allowOnce = false;
            }, 2500);
          }
        : undefined;

    try {
      Promise.resolve(chrome.runtime.sendMessage(payload))
        .then((res) => updateBannerWithResponse(res, result.action, source, onProceed))
        .catch(() => {});
    } catch {
      // ignore if extension context was invalidated
    }

    if (result.action === "BLOCK") {
      ev?.preventDefault?.();
      ev?.stopImmediatePropagation?.();
      showBanner({ action: "BLOCK", rulesVersion: lastRulesVersion, source });
      return true;
    }

    if (result.action === "FLAG" && (source === "paste" || (canOverride && !allowOnce))) {
      if (canOverride && source !== "paste") {
        ev?.preventDefault?.();
        ev?.stopImmediatePropagation?.();
      }
      showBanner({
        action: "FLAG",
        rulesVersion: lastRulesVersion,
        source,
        onProceed,
      });
      return true;
    }
    return false;
  }

  document.addEventListener(
    "paste",
    (ev) => {
      const pasted = ev.clipboardData?.getData("text/plain") || "";
      if (pasted) inspectAndReport(pasted, ev.target, ev, false, "paste");
    },
    true
  );

  document.addEventListener(
    "keydown",
    (ev) => {
      if (ev.isComposing || ev.key !== "Enter" || ev.shiftKey) return;
      const text = extractInputText(ev.target);
      if (text) inspectAndReport(text, ev.target, ev, true, "send");
    },
    true
  );
})();
