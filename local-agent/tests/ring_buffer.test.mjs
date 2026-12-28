import assert from "node:assert/strict";
import test from "node:test";

import {
  MAX_RING_BUFFER,
  getHealth,
  pushRingBuffer,
  readRingBuffer,
  withFailOpenTimeout,
} from "../background/ring_buffer.js";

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

test("ring buffer caps strictly at 300 entries (FIFO eviction)", async () => {
  const storageSession = createMemoryStorage();
  for (let i = 0; i < 500; i++) {
    await pushRingBuffer(
      { eventId: `evt-${i}`, verdict: "ALLOW", domainHash: "sha256:abc" },
      storageSession
    );
  }
  const entries = await readRingBuffer(storageSession);
  assert.equal(entries.length, MAX_RING_BUFFER);
  assert.equal(entries[0].eventId, "evt-200");
  assert.equal(entries[entries.length - 1].eventId, "evt-499");
});

test("withFailOpenTimeout returns fallback and increments failOpenCount on timeout", async () => {
  const storageSession = createMemoryStorage();
  const res = await withFailOpenTimeout(
    () => new Promise((resolve) => setTimeout(() => resolve("late"), 200)),
    25,
    { verdict: "ALLOW", reason: "fail_open_timeout" },
    storageSession
  );
  assert.equal(res.failedOpen, true);
  assert.equal(res.value.verdict, "ALLOW");

  const health = await getHealth(storageSession);
  assert.equal(health.failOpenCount, 1);
  assert.equal(health.consecutiveErrors, 1);
});
