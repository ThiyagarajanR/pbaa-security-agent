/**
 * Atomic chrome.declarativeNetRequest manager + RE2 validation + 3-snapshot rollback.
 */

import { normalizeHost } from "./crypto_utils.js";
import { createDefaultRuleSet, isProtectedHost, isSafeLinearRegex } from "./evaluator.js";

const STORAGE_ACTIVE_KEY = "activeRuleSet";
const STORAGE_HISTORY_KEY = "ruleHistory";
const MAX_HISTORY = 3;
const DYNAMIC_RULE_ID_BASE = 10000;

export async function getActiveRuleSet(storageLocal = globalThis.chrome?.storage?.local) {
  if (!storageLocal) return createDefaultRuleSet();
  const data = await storageLocal.get({ [STORAGE_ACTIVE_KEY]: createDefaultRuleSet() });
  return data[STORAGE_ACTIVE_KEY] || createDefaultRuleSet();
}

export async function getRuleHistory(storageLocal = globalThis.chrome?.storage?.local) {
  if (!storageLocal) return [];
  const data = await storageLocal.get({ [STORAGE_HISTORY_KEY]: [] });
  return Array.isArray(data[STORAGE_HISTORY_KEY]) ? data[STORAGE_HISTORY_KEY] : [];
}

async function checkDnrRegexSupport(pattern, dnr = globalThis.chrome?.declarativeNetRequest) {
  if (!isSafeLinearRegex(pattern)) return false;
  if (dnr?.isRegexSupported) {
    try {
      const result = await dnr.isRegexSupported({
        regex: pattern,
        isCaseSensitive: false,
      });
      return Boolean(result?.isSupported);
    } catch {
      return false;
    }
  }
  return true;
}

function buildDnrRules(ruleSet) {
  const rules = [];
  let nextId = DYNAMIC_RULE_ID_BASE;

  for (const domain of ruleSet.domains || []) {
    const clean = normalizeHost(domain);
    if (!clean || isProtectedHost(clean)) continue;
    rules.push({
      id: nextId++,
      priority: 50,
      action: {
        type: "redirect",
        redirect: {
          extensionPath: `/pages/blocked.html?reason=rule_delta_patch&verdict=BLOCK&ver=${encodeURIComponent(ruleSet.rulesVersion)}&host=${encodeURIComponent(clean)}`,
        },
      },
      condition: {
        requestDomains: [clean],
        resourceTypes: ["main_frame"],
      },
    });
  }

  for (const rx of ruleSet.regexRules || []) {
    if (!rx?.pattern || rx.action === "FLAG") continue;
    rules.push({
      id: nextId++,
      priority: 40,
      action: {
        type: "redirect",
        redirect: {
          extensionPath: `/pages/blocked.html?reason=regex_rule&verdict=BLOCK&ver=${encodeURIComponent(ruleSet.rulesVersion)}`,
        },
      },
      condition: {
        regexFilter: rx.pattern,
        resourceTypes: ["main_frame"],
      },
    });
  }

  return rules;
}

async function syncDynamicRules(ruleSet, dnr = globalThis.chrome?.declarativeNetRequest) {
  if (!dnr?.getDynamicRules || !dnr?.updateDynamicRules) return;
  const existing = await dnr.getDynamicRules();
  const removeRuleIds = existing
    .map((r) => r.id)
    .filter((id) => id >= DYNAMIC_RULE_ID_BASE);
  const addRules = buildDnrRules(ruleSet);
  await dnr.updateDynamicRules({ removeRuleIds, addRules });
}

let dnrMutexChain = Promise.resolve();

function withDnrLock(fn) {
  const run = dnrMutexChain.then(fn, fn);
  dnrMutexChain = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

export async function applyRuleDeltaPatch(
  patch,
  {
    storageLocal = globalThis.chrome?.storage?.local,
    dnr = globalThis.chrome?.declarativeNetRequest,
  } = {}
) {
  return withDnrLock(async () => {
    if (!patch || typeof patch !== "object" || !patch.newVersion) {
      return { applied: false, reason: "invalid_patch_schema" };
    }

    const current = await getActiveRuleSet(storageLocal);
    const history = await getRuleHistory(storageLocal);

    const hashSet = new Set(current.domainHashes || []);
    for (const h of patch.addDomainHashes || []) {
      if (typeof h === "string" && h.startsWith("sha256:")) hashSet.add(h);
    }

    const domainSet = new Set(current.domains || []);
    for (const d of patch.addDomains || []) {
      const clean = normalizeHost(d);
      if (clean && !isProtectedHost(clean)) domainSet.add(clean);
    }

    const removedIds = new Set(patch.removeRuleIds || []);
    const regexMap = new Map(
      (current.regexRules || [])
        .filter((r) => r?.ruleId && !removedIds.has(r.ruleId))
        .map((r) => [r.ruleId, r])
    );

    let rejectedRegex = 0;
    for (const candidate of patch.addRegex || []) {
      if (!candidate?.ruleId || !candidate?.pattern) continue;
      const supported = await checkDnrRegexSupport(candidate.pattern, dnr);
      if (supported) {
        regexMap.set(candidate.ruleId, candidate);
      } else {
        rejectedRegex += 1;
      }
    }

    const nextRuleSet = {
      rulesVersion: patch.newVersion,
      patchId: patch.patchId || `patch-${patch.newVersion}`,
      domainHashes: Array.from(hashSet),
      domains: Array.from(domainSet),
      allowlistDomains: current.allowlistDomains || [],
      regexRules: Array.from(regexMap.values()),
      appliedAt: new Date().toISOString(),
    };

    // Atomic swap: only persist & push history after DNR update succeeds
    await syncDynamicRules(nextRuleSet, dnr);

    const nextHistory = [current, ...history].slice(0, MAX_HISTORY);
    if (storageLocal) {
      await storageLocal.set({
        [STORAGE_ACTIVE_KEY]: nextRuleSet,
        [STORAGE_HISTORY_KEY]: nextHistory,
      });
    }

    return {
      applied: true,
      rulesVersion: nextRuleSet.rulesVersion,
      rejectedRegex,
      domainCount: nextRuleSet.domains.length,
      hashCount: nextRuleSet.domainHashes.length,
    };
  });
}

export async function rollbackToPreviousVersion({
  storageLocal = globalThis.chrome?.storage?.local,
  dnr = globalThis.chrome?.declarativeNetRequest,
} = {}) {
  return withDnrLock(async () => {
    const history = await getRuleHistory(storageLocal);
    if (history.length === 0) {
      return { rolledBack: false, reason: "no_previous_snapshot" };
    }
    const [previous, ...rest] = history;
    await syncDynamicRules(previous, dnr);
    if (storageLocal) {
      await storageLocal.set({
        [STORAGE_ACTIVE_KEY]: previous,
        [STORAGE_HISTORY_KEY]: rest,
      });
    }
    return { rolledBack: true, rulesVersion: previous.rulesVersion };
  });
}
