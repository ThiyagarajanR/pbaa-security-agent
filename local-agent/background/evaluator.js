/**
 * < 5 ms deterministic local evaluator (allowlist, domainHash Set, safe regex & DOM heuristics).
 * Designed to run with zero external dependencies in both Chrome MV3 and Node.js.
 */

import { normalizeHost } from "./crypto_utils.js";

export const PROTECTED_DOMAINS = Object.freeze([
  "google.com",
  "github.com",
  "localhost",
  "127.0.0.1",
  "example.com",
  "wikipedia.org",
  "mozilla.org",
]);

const SUSPICIOUS_TLDS = [".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq", ".top"];
const LOOKAROUND_OR_BACKREF = /\(\?[=!<]|\\[1-9]/;
const NESTED_QUANTIFIER = /\([^)]*[+*][^)]*\)[+*?{]|\([^)]*\|[^)]*\)[+*]{1,}/;

export function isProtectedHost(host) {
  const clean = normalizeHost(host);
  if (!clean) return false;
  return PROTECTED_DOMAINS.some((anchor) => clean === anchor || clean.endsWith(`.${anchor}`));
}

export function isSafeLinearRegex(pattern) {
  if (typeof pattern !== "string" || !pattern || pattern.length > 256) return false;
  if (LOOKAROUND_OR_BACKREF.test(pattern)) return false;
  if (NESTED_QUANTIFIER.test(pattern)) return false;
  try {
    // Syntax check only; Chrome DNR validates with native C++ RE2 before activation.
    new RegExp(pattern, "i");
    return true;
  } catch {
    return false;
  }
}

export function createDefaultRuleSet() {
  return {
    rulesVersion: "2026.12.28.1",
    patchId: "baseline",
    domainHashes: [],
    domains: [],
    allowlistDomains: [...PROTECTED_DOMAINS],
    regexRules: [],
    appliedAt: new Date().toISOString(),
  };
}

export function evaluateEvent(event, ruleSet = createDefaultRuleSet()) {
  const start = globalThis.performance?.now ? globalThis.performance.now() : Date.now();
  const host = normalizeHost(event.sanitizedHost || event.url || "");
  const domainHash = event.domainHash || "";
  const dom = event.domSignals || {};

  const finish = (verdict, reason) => {
    const end = globalThis.performance?.now ? globalThis.performance.now() : Date.now();
    return {
      verdict,
      reason,
      evalLatencyMs: Number((end - start).toFixed(3)),
    };
  };

  // 1. Protected allowlist check (unless explicit high prompt-injection score)
  if (
    host &&
    (isProtectedHost(host) || (ruleSet.allowlistDomains || []).includes(host)) &&
    !dom.formActionMismatch &&
    (dom.promptInjectionScore || 0) < 0.5
  ) {
    return finish("ALLOW", "protected_allowlist");
  }

  // 2. O(1) domainHash Set lookup (synced via ruleDeltaPatch)
  const hashSet =
    ruleSet._hashSet instanceof Set ? ruleSet._hashSet : new Set(ruleSet.domainHashes || []);
  if (domainHash && hashSet.has(domainHash)) {
    return finish("BLOCK", "matched_domain_hash_rule");
  }

  // 3. O(1) plaintext domain Set lookup
  const domainSet =
    ruleSet._domainSet instanceof Set ? ruleSet._domainSet : new Set(ruleSet.domains || []);
  if (host && domainSet.has(host)) {
    return finish("BLOCK", "matched_domain_rule");
  }

  // 4. Validated linear-time regex rules
  for (const rx of ruleSet.regexRules || []) {
    if (!rx || !isSafeLinearRegex(rx.pattern)) continue;
    const re = new RegExp(rx.pattern, "i");
    const target = event.url || host;
    if (target && re.test(target)) {
      return finish(rx.action === "FLAG" ? "FLAG" : "BLOCK", `matched_regex:${rx.ruleId || "rx"}`);
    }
  }

  // 5. Fast deterministic DOM / prompt-injection heuristics
  if ((dom.promptInjectionScore || 0) >= 0.85) {
    return finish("BLOCK", "high_prompt_injection_score");
  }
  if ((dom.promptInjectionScore || 0) >= 0.45) {
    return finish("FLAG", "medium_prompt_injection_score");
  }
  if (dom.formActionMismatch && dom.hasPasswordField) {
    return finish("ALLOW_UNCERTAIN", "dom_password_form_mismatch");
  }
  if (dom.formActionMismatch || dom.brandClaim) {
    return finish("ALLOW_UNCERTAIN", "dom_suspicious_signals");
  }
  if (host && SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
    return finish("ALLOW_UNCERTAIN", "suspicious_tld");
  }
  if (event.hasCanary && event.originType === "external_untrusted") {
    return finish("ALLOW_UNCERTAIN", "untrusted_canary_lineage");
  }

  return finish("ALLOW", "default_benign");
}

export function hydrateRuleSetIndexes(ruleSet) {
  return {
    ...ruleSet,
    _hashSet: new Set(ruleSet.domainHashes || []),
    _domainSet: new Set(ruleSet.domains || []),
  };
}
