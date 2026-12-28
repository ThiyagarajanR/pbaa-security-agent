(() => {
  "use strict";

  const FRIENDLY_VERDICTS = {
    BLOCK: "Block",
    FLAG: "Warn",
    WARN: "Warn",
    ALLOW: "Allow",
  };

  const FRIENDLY_REASONS = {
    matched_domain_hash_rule: "This website matched a known unsafe site rule.",
    matched_domain_rule: "This website is on your blocked sites list.",
    rule_delta_patch: "This website was recently blocked by a safety update.",
    regex_rule: "This web address matched a blocked safety pattern.",
    baseline_phishing_feed: "This website is listed as a known scam or phishing site.",
    high_prompt_injection_score: "This page tried to send unsafe instructions to an AI tool.",
    tainted_canary_cross_origin_egress:
      "Copied text from an untrusted website tried to send data to another site.",
    tainted_cross_origin_egress:
      "Copied text from an untrusted website tried to leave this site.",
    matched_rule: "This website matched a saved safety rule.",
  };

  function friendlyReason(rawReason) {
    if (!rawReason) return FRIENDLY_REASONS.matched_rule;
    if (FRIENDLY_REASONS[rawReason]) return FRIENDLY_REASONS[rawReason];
    if (rawReason.startsWith("matched_regex:")) {
      return "This web address matched a blocked safety pattern.";
    }
    return "This website matched an active safety rule.";
  }

  const params = new URLSearchParams(window.location.search);
  const rawVerdict = (params.get("verdict") || "BLOCK").toUpperCase();

  document.getElementById("blocked-host").textContent = params.get("host") || "this website";
  document.getElementById("blocked-verdict").textContent = FRIENDLY_VERDICTS[rawVerdict] || "Block";
  document.getElementById("blocked-reason").textContent = friendlyReason(params.get("reason"));
  document.getElementById("blocked-version").textContent = params.get("ver") || "saved rules";

  document.getElementById("go-back-btn").addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });
})();
