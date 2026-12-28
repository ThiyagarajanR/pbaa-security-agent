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

function parseBraceQuantifier(pattern, startIdx) {
  if (pattern[startIdx] !== "{") return null;
  const closeIdx = pattern.indexOf("}", startIdx + 1);
  if (closeIdx === -1) return null;
  const body = pattern.slice(startIdx + 1, closeIdx);
  const match = /^(\d+)(?:,(\d*))?$/.exec(body);
  if (!match) return null;
  const min = Number(match[1]);
  const isUnbounded = match[2] === "";
  const max = match[2] === undefined ? min : isUnbounded ? Infinity : Number(match[2]);
  if (max < min) return null;
  return {
    endIdx: closeIdx,
    isRepeating: isUnbounded || max > 1,
  };
}

function readQuantifierAt(pattern, idx) {
  const ch = pattern[idx];
  if (ch === "*" || ch === "+") {
    const lazyEnd = pattern[idx + 1] === "?" || pattern[idx + 1] === "+" ? idx + 1 : idx;
    return { endIdx: lazyEnd, isRepeating: true, token: pattern.slice(idx, lazyEnd + 1) };
  }
  if (ch === "?") {
    return { endIdx: idx, isRepeating: false, token: "?" };
  }
  if (ch === "{") {
    const brace = parseBraceQuantifier(pattern, idx);
    if (brace) {
      const lazyEnd =
        pattern[brace.endIdx + 1] === "?" || pattern[brace.endIdx + 1] === "+"
          ? brace.endIdx + 1
          : brace.endIdx;
      return { endIdx: lazyEnd, isRepeating: brace.isRepeating, token: pattern.slice(idx, lazyEnd + 1) };
    }
  }
  return null;
}

function hasUnsafeRegexConstruct(pattern) {
  const stack = [];
  let inEscape = false;
  let inCharClass = false;
  let wildcardRepeatCount = 0;
  let prevAtom = "";
  let prevAtomRepeating = false;
  let repeatAtomRun = 0;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (inEscape) {
      inEscape = false;
      const atom = `\\${ch}`;
      const quant = readQuantifierAt(pattern, i + 1);
      const isRepeating = Boolean(quant?.isRepeating);
      if (isRepeating) {
        if (stack.length > 0) stack[stack.length - 1].hasRepeat = true;
        if (atom === prevAtom && prevAtomRepeating) return true;
        repeatAtomRun = atom === prevAtom ? repeatAtomRun + 1 : 1;
        if (repeatAtomRun >= 2 && atom === prevAtom) return true;
        i = quant.endIdx;
      } else {
        if (quant) i = quant.endIdx;
        repeatAtomRun = 0;
      }
      prevAtom = atom;
      prevAtomRepeating = isRepeating;
      continue;
    }
    if (ch === "\\") {
      inEscape = true;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      const classStart = i;
      inCharClass = true;
      let j = i + 1;
      if (j < pattern.length && pattern[j] === "^") j += 1;
      if (j < pattern.length && pattern[j] === "]") j += 1;
      while (j < pattern.length) {
        if (pattern[j] === "\\") {
          j += 2;
          continue;
        }
        if (pattern[j] === "]") break;
        j += 1;
      }
      if (j >= pattern.length) return true; // unclosed character class
      const atom = pattern.slice(classStart, j + 1);
      inCharClass = false;
      i = j;
      const quant = readQuantifierAt(pattern, i + 1);
      const isRepeating = Boolean(quant?.isRepeating);
      if (isRepeating) {
        if (stack.length > 0) stack[stack.length - 1].hasRepeat = true;
        if (atom === prevAtom && prevAtomRepeating) return true;
        repeatAtomRun = atom === prevAtom ? repeatAtomRun + 1 : 1;
        if (repeatAtomRun >= 2 && atom === prevAtom) return true;
        i = quant.endIdx;
      } else {
        if (quant) i = quant.endIdx;
        repeatAtomRun = 0;
      }
      prevAtom = atom;
      prevAtomRepeating = isRepeating;
      continue;
    }

    if (ch === "(") {
      stack.push({ hasRepeat: false, hasAlternation: false });
      prevAtom = "";
      prevAtomRepeating = false;
      repeatAtomRun = 0;
      continue;
    }

    if (ch === "|") {
      if (stack.length > 0) stack[stack.length - 1].hasAlternation = true;
      prevAtom = "";
      prevAtomRepeating = false;
      repeatAtomRun = 0;
      continue;
    }

    if (ch === ")") {
      if (stack.length === 0) return true;
      const frame = stack.pop();
      const quant = readQuantifierAt(pattern, i + 1);
      if (quant) {
        // Reject nested quantifiers (including {m,} / {m,n}), double-wrapped repeating groups,
        // and alternation groups repeated with +, *, or {m,}.
        if (quant.isRepeating && (frame.hasRepeat || frame.hasAlternation)) {
          return true;
        }
        if (stack.length > 0 && (frame.hasRepeat || quant.isRepeating)) {
          stack[stack.length - 1].hasRepeat = true;
        }
        i = quant.endIdx;
      } else if (stack.length > 0 && frame.hasRepeat) {
        stack[stack.length - 1].hasRepeat = true;
      }
      prevAtom = "";
      prevAtomRepeating = false;
      repeatAtomRun = 0;
      continue;
    }

    const atom = ch === "." ? "." : ch;
    const quant = readQuantifierAt(pattern, i + 1);
    const isRepeating = Boolean(quant?.isRepeating);
    if (isRepeating) {
      if (stack.length > 0) stack[stack.length - 1].hasRepeat = true;
      if (atom === ".") {
        wildcardRepeatCount += 1;
        if (wildcardRepeatCount >= 2) return true;
      }
      if (atom === prevAtom && prevAtomRepeating) return true;
      i = quant.endIdx;
      prevAtom = atom;
      prevAtomRepeating = true;
      repeatAtomRun = 1;
    } else {
      if (quant) i = quant.endIdx;
      prevAtom = atom;
      prevAtomRepeating = false;
      repeatAtomRun = 0;
    }
  }

  return stack.length !== 0;
}

export function isProtectedHost(host) {
  const clean = normalizeHost(host);
  if (!clean) return false;
  return PROTECTED_DOMAINS.some((anchor) => clean === anchor || clean.endsWith(`.${anchor}`));
}

export function isSafeLinearRegex(pattern) {
  if (typeof pattern !== "string" || !pattern || pattern.length > 256) return false;
  if (LOOKAROUND_OR_BACKREF.test(pattern)) return false;
  if (hasUnsafeRegexConstruct(pattern)) return false;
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

  // 0. CaMeL Taint-Egress Capability Policy (arXiv:2503.18813):
  // Untrusted lineage data (parentEventId + external_untrusted) attempting cross-origin egress
  // must never silently pass protected allowlists.
  const extActionHost = normalizeHost(dom.externalFormActionHost || "");
  const isCrossOriginTarget = Boolean(
    dom.formActionMismatch || (extActionHost && host && extActionHost !== host)
  );
  if (
    event.parentEventId &&
    event.originType === "external_untrusted" &&
    isCrossOriginTarget
  ) {
    if (event.hasCanary || (dom.promptInjectionScore || 0) >= 0.3) {
      return finish("BLOCK", "tainted_canary_cross_origin_egress");
    }
    return finish("FLAG", "tainted_cross_origin_egress");
  }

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

  // 4. Pre-compiled linear-time regex rules (falls back to on-demand check if unhydrated)
  const target = event.url || host;
  if (target) {
    if (Array.isArray(ruleSet._compiledRegex)) {
      for (const compiled of ruleSet._compiledRegex) {
        if (compiled.regex.test(target)) {
          return finish(compiled.action, compiled.reason);
        }
      }
    } else {
      for (const rx of ruleSet.regexRules || []) {
        if (!rx || !isSafeLinearRegex(rx.pattern)) continue;
        const re = new RegExp(rx.pattern, "i");
        if (re.test(target)) {
          return finish(rx.action === "FLAG" ? "FLAG" : "BLOCK", `matched_regex:${rx.ruleId || "rx"}`);
        }
      }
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
  const compiledRegex = [];
  for (const rx of ruleSet.regexRules || []) {
    if (!rx || !isSafeLinearRegex(rx.pattern)) continue;
    try {
      compiledRegex.push({
        regex: new RegExp(rx.pattern, "i"),
        action: rx.action === "FLAG" ? "FLAG" : "BLOCK",
        reason: `matched_regex:${rx.ruleId || "rx"}`,
      });
    } catch {
      // Skip invalid patterns safely
    }
  }
  return {
    ...ruleSet,
    _hashSet: new Set(ruleSet.domainHashes || []),
    _domainSet: new Set(ruleSet.domains || []),
    _compiledRegex: compiledRegex,
  };
}
