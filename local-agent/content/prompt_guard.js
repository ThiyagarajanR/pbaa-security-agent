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
  let allowOnce = false;

  function scorePrompt(text) {
    const snippet = (text || "").slice(0, 4096);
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

  function showBanner({ action, score, rulesVersion, onProceed }) {
    removeBanner();
    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.setAttribute("role", "alert");
    Object.assign(banner.style, {
      position: "fixed",
      bottom: "18px",
      right: "18px",
      zIndex: "2147483647",
      maxWidth: "380px",
      padding: "12px 14px",
      borderRadius: "10px",
      fontFamily: "system-ui, -apple-system, sans-serif",
      fontSize: "13px",
      lineHeight: "1.4",
      color: "#fff",
      background: action === "BLOCK" ? "#8b1e2d" : "#805b10",
      border: `1px solid ${action === "BLOCK" ? "#ff5c72" : "#f5b041"}`,
      boxShadow: "0 10px 28px rgba(0,0,0,0.4)",
    });

    const msg = document.createElement("div");
    msg.textContent =
      action === "BLOCK"
        ? `PBAA blocked submission (rulesVersion ${rulesVersion || "active"}, risk ${score}): high-risk prompt injection or secret exfiltration detected locally.`
        : `PBAA warning (risk ${score}): potential prompt-injection phrasing detected locally.`;
    banner.appendChild(msg);

    const actions = document.createElement("div");
    Object.assign(actions.style, { display: "flex", gap: "8px", marginTop: "10px" });

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.textContent = action === "BLOCK" ? "Dismiss" : "Cancel";
    Object.assign(dismissBtn.style, {
      padding: "5px 10px",
      borderRadius: "6px",
      border: "1px solid rgba(255,255,255,0.4)",
      background: "transparent",
      color: "#fff",
      cursor: "pointer",
    });
    dismissBtn.addEventListener("click", removeBanner);
    actions.appendChild(dismissBtn);

    if (action === "FLAG" && typeof onProceed === "function") {
      const proceedBtn = document.createElement("button");
      proceedBtn.type = "button";
      proceedBtn.textContent = "Send anyway";
      Object.assign(proceedBtn.style, {
        padding: "5px 10px",
        borderRadius: "6px",
        border: "none",
        background: "#fff",
        color: "#111",
        fontWeight: "600",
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

  function extractInputText(target) {
    if (!target) return "";
    if (typeof target.value === "string") return target.value;
    if (target.isContentEditable) return target.textContent || "";
    return "";
  }

  function inspectAndReport(text, target, ev, canOverride) {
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
    try {
      chrome.runtime.sendMessage(payload).catch?.(() => {});
    } catch {
      // ignore
    }

    if (result.action === "BLOCK") {
      ev?.preventDefault?.();
      ev?.stopImmediatePropagation?.();
      showBanner({ action: "BLOCK", score: result.score });
      return true;
    }

    if (result.action === "FLAG" && canOverride && !allowOnce) {
      ev?.preventDefault?.();
      ev?.stopImmediatePropagation?.();
      showBanner({
        action: "FLAG",
        score: result.score,
        onProceed: () => {
          allowOnce = true;
          setTimeout(() => {
            allowOnce = false;
          }, 2500);
        },
      });
      return true;
    }
    return false;
  }

  document.addEventListener(
    "paste",
    (ev) => {
      const pasted = ev.clipboardData?.getData("text/plain") || "";
      if (pasted) inspectAndReport(pasted, ev.target, null, false);
    },
    true
  );

  document.addEventListener(
    "keydown",
    (ev) => {
      if (ev.key !== "Enter" || ev.shiftKey) return;
      const text = extractInputText(ev.target);
      if (text) inspectAndReport(text, ev.target, ev, true);
    },
    true
  );
})();
