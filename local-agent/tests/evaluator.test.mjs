import assert from "node:assert/strict";
import test from "node:test";

import { computeDomainHash } from "../background/crypto_utils.js";
import { applyRuleDeltaPatch, getActiveRuleSet, rollbackToPreviousVersion } from "../background/dnr_manager.js";
import { createDefaultRuleSet, evaluateEvent, hydrateRuleSetIndexes, isSafeLinearRegex } from "../background/evaluator.js";

function createMemoryStorage() {
  const store = new Map();
  return {
    async get(defaults) {
      const out = {};
      for (const [k, v] of Object.entries(defaults)) {
        out[k] = store.has(k) ? structuredClone(store.get(k)) : structuredClone(v);
      }
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) {
        store.set(k, structuredClone(v));
      }
    },
  };
}

function createFakeDnr() {
  let rules = [];
  return {
    async getDynamicRules() {
      return [...rules];
    },
    async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
      const rem = new Set(removeRuleIds);
      rules = rules.filter((r) => !rem.has(r.id)).concat(addRules);
    },
    async isRegexSupported({ regex }) {
      return { isSupported: isSafeLinearRegex(regex) };
    },
    _dump: () => [...rules],
  };
}

test("protected allowlist returns ALLOW", () => {
  const res = evaluateEvent({ sanitizedHost: "github.com", domSignals: {} });
  assert.equal(res.verdict, "ALLOW");
  assert.equal(res.reason, "protected_allowlist");
});

test("evaluator rejects ReDoS patterns", () => {
  assert.equal(isSafeLinearRegex("(a+)+$"), false);
  assert.equal(isSafeLinearRegex("([a-zA-Z]+)*$"), false);
  assert.equal(isSafeLinearRegex("(?=.*login).+"), false);
  assert.equal(isSafeLinearRegex("^https?://evil\\.test/login"), true);
});

test("1,000 deterministic evaluations stay well under 5ms p99", async () => {
  const hash = await computeDomainHash("evil-examplebank.test");
  const ruleSet = hydrateRuleSetIndexes({
    ...createDefaultRuleSet(),
    domainHashes: [hash],
  });
  const timings = [];
  for (let i = 0; i < 1000; i++) {
    const res = evaluateEvent(
      { sanitizedHost: i % 2 === 0 ? "evil-examplebank.test" : "safe-blog.test", domainHash: i % 2 === 0 ? hash : "sha256:0000" },
      ruleSet
    );
    timings.push(res.evalLatencyMs);
  }
  timings.sort((a, b) => a - b);
  const median = timings[500];
  const p99 = timings[990];
  assert.ok(median < 1.0, `median ${median}ms >= 1ms`);
  assert.ok(p99 < 5.0, `p99 ${p99}ms >= 5ms`);
});

test("applyRuleDeltaPatch rejects unsafe regex and rolls back atomically", async () => {
  const storageLocal = createMemoryStorage();
  const dnr = createFakeDnr();
  const badHash = await computeDomainHash("secure-examplebank-login.test");

  const applied = await applyRuleDeltaPatch(
    {
      patchId: "patch-2026.12.28.2",
      baseVersion: "2026.12.28.1",
      newVersion: "2026.12.28.2",
      addDomainHashes: [badHash],
      addDomains: ["secure-examplebank-login.test", "google.com"],
      addRegex: [
        { ruleId: "bad-rx", pattern: "(a+)+$", action: "BLOCK" },
        { ruleId: "good-rx", pattern: "^https?://phish\\.test/", action: "BLOCK" },
      ],
    },
    { storageLocal, dnr }
  );
  assert.equal(applied.applied, true);
  assert.equal(applied.rejectedRegex, 1);

  const active = await getActiveRuleSet(storageLocal);
  assert.equal(active.rulesVersion, "2026.12.28.2");
  assert.ok(active.domains.includes("secure-examplebank-login.test"));
  assert.ok(!active.domains.includes("google.com"));

  const rolled = await rollbackToPreviousVersion({ storageLocal, dnr });
  assert.equal(rolled.rolledBack, true);
  assert.equal(rolled.rulesVersion, "2026.12.28.1");
});
