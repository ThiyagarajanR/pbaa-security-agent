# PBAA Hybrid Browser-Level Security Agent — Submission Summary

- **Repository:** `https://github.com/ThiyagarajanR/pbaa-security-agent`
- **Local Branch / Snapshot:** `main` (commit `207ed73` prior to adding this file; local commits ready to push to `origin/main`)
- **Date:** 2026-12-29

---

## 1. Overview

PBAA is a two-tier, privacy-first browser security system implementing a **Perceive → Decide → Act → Adapt** loop without requiring a local LLM, vector database, or continuous retraining:

1. **20% Local Reflex Agent (`local-agent/` — Chrome Manifest V3):**
   - Sub-5 ms deterministic URL/DOM/prompt-injection checks and `chrome.declarativeNetRequest` (C++ network stack) blocking.
   - Ephemerality-safe storage: `chrome.storage.session` (300-entry rolling audit buffer + pending queue) and `chrome.storage.local` (versioned rules + 3-snapshot rollback).
   - Stack-based ReDoS guard, sender origin validation (`sender.id`), sync/DNR mutexes, `Retry-After` backoff, `422` poison-batch drop, and plain **Allow / Warn / Block** UI.
2. **80% Cloud Reasoning Agent (`cloud-agent/` — Python 3.12 / FastAPI on Cloud Run):**
   - Endpoints: `GET /` (zero-install white Material 3 tabbed demo sandbox), `GET /health`, `POST /verify-and-sync`, and isolated `POST /demo/verify` + `POST /demo/reset`.
   - Bounded async graph (`Context → Reputation → Gemini Verify → Corroboration`), hard-capped at `max_hops = 2`, `8.0 s` per-event deadline, and parallel batching via `asyncio.Semaphore(5)` under a `24.0 s` batch cap.
   - RE2-validated `ruleDeltaPatch` synthesis with protected anchor allowlist and `domainHash == sha256(sanitizedHost)` integrity verification.

---

## 2. Google DeepMind Research Grounding & Safeguards

- **CaMeL — *"Defeating Prompt Injections by Design"*** ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813))  
  Deterministic **taint-egress capability policy** enforced in both `ContextNode`/`GeminiVerifyNode` (backend) and `evaluateEvent` (extension): untrusted lineage data (`parentEventId` + `external_untrusted`) attempting cross-origin egress bypasses protected allowlists and cannot be downgraded to `ALLOW` by an LLM.
- ***"Lessons from Defending Gemini Against Indirect Prompt Injections"*** ([arXiv:2505.14534](https://arxiv.org/abs/2505.14534))  
  **Per-request randomized spotlighting nonces** (`secrets.token_hex(8)`) wrap untrusted telemetry in `<untrusted_telemetry_<nonce>>...</untrusted_telemetry_<nonce>>` with `<`/`>` escaped as `\u003c`/`\u003e` and bound in `system_instruction`.
- **User Alignment Critic & Structured Signals**  
  Resolves brand claims into normalized `claimed_brand_id` alongside structured booleans (`has_parent_lineage`, `tainted_cross_origin_egress`, `form_action_mismatch`).

---

## 3. Verified Quality, Security & Performance Results

| Check | Result | Notes |
| :--- | :--- | :--- |
| **Backend unit & regression tests** (`cloud-agent/.venv/bin/pytest -q cloud-agent/tests`) | **50 / 50 PASS** (1.43s) | Includes auth, payload cap, rate limiting, graph bounds, ReDoS, C-01..C-04, H-01..H-12, M-01..M-12, and DeepMind safeguard tests |
| **Golden eval suite** (`evals/run_evals.py`) | **21 / 21 PASS** | Benign, phishing, prompt-injection, hop-cap, ReDoS rejection, and positive safe-regex (`redos-pos-01`) cases (tautology removed) |
| **Shell script syntax** (`bash -n scripts/*.sh`) | **PASS** | `deploy_cloud_run.sh` (Secret Manager + safe YAML `--env-vars-file` + macOS `mktemp -d`) and `demo_e2e.sh` (portable SHA-256 + strict JSON assertions) |
| **Extension static checks** (`local-agent/`) | **PASS** | Valid MV3 `manifest.json` and `baseline_rules.json`, balanced delimiters, zero `innerHTML`/`eval`/inline handlers |
| **UI / WCAG 2.1 contrast audit** (`demo.css`, `demo.html`, `demo.js`) | **PASS** | Pure white Material 3 tabbed UI, Google Red header & Green card shadows, always-visible `Allow website` override with inline confirmation, plain Allow/Warn/Block copy, AA text contrast (`>= 4.5:1`) |

### Measured Speed Improvement (Local Benchmark)
- **Prompt-injection scan (`cloud-agent/app/graph/context_node.py`):**  
  15,000 scans on clean text dropped from **`254.9 ms` → `168.9 ms`** — **`1.51×` faster (`33.7%` less CPU, ~`0.011 ms`/scan)** by skipping duplicate `leeted` passes when identical to `folded`, with zero loss in detection.

### Production-Ready Optimizations Applied (Pending Live API / Node.js Timing)
- **Pooled `httpx.AsyncClient` + bounded 5-min TTL cache** (`reputation_node.py`, `2048` entries, caches definitive `CLEAN`/`MALICIOUS` only) — avoids fresh TCP/TLS handshakes on live Web Risk / Safe Browsing v5 calls and serves repeat lookups in microseconds.
- **Pre-compiled regex cache** (`local-agent/background/evaluator.js`) — validates and compiles `regexRules` once in `hydrateRuleSetIndexes()` (`_compiledRegex`), so `evaluateEvent()` executes `.test()` only.

---

## 4. Security Hardening Summary

Completed via a read-only Teamwork QA pass (50 deduplicated findings) followed by direct Critical fixes, a 4-worker fix Swarm, and a 3-worker verification Swarm:

- **Isolated sandbox:** `/demo/verify` and `/demo/reset` use a dedicated in-memory store with `mock` reputation and no Gemini key (cannot poison production rules or burn paid API quota).
- **Tenant & hash integrity:** Corroboration queries require `tenant_id` and normalize query/fragment strings; `RuleSynthesizer` validates `domainHash == sha256(sanitizedHost)`, blocks protected hashes, pairs verdicts positionally, and guards commits with `asyncio.Lock`.
- **Pre-auth crash & DoS defense:** Middleware rejects lone UTF-16 surrogates, `NaN`/`Infinity`/`1e309`, UTF-8 BOM tricks, and nesting depth `> 64` with HTTP `400`; streaming `1 MiB` cap returns `413`; null-byte hosts return `422`; `TRUSTED_PROXY_HOPS` prevents `X-Forwarded-For` spoofing; rate limiter caps/evicts expired buckets.
- **Secret & container hygiene:** Fixed `.env.example` SHA-256 hash (`5e28c05b...`), added `cloud-agent/.dockerignore`, switched `Dockerfile` to `exec uvicorn` with read-only `/app`, and added `ENVIRONMENT=production` guard blocking `ALLOW_DEV_DEFAULT_TOKEN=true`.

---

## 5. Known Remaining Items (Post-MVP Production Roadmap)

1. Push local commits on `main` to GitHub (`origin/main`).
2. Install Node.js to execute `node --test local-agent/tests/*.test.mjs`, and load `local-agent/` unpacked in Chrome for live MV3 testing.
3. Add Redis / Cloud Armor for multi-instance rate limiting and per-tenant Firestore patch scoping for multi-tenant Cloud Run deployments.
4. Add a `Content-Security-Policy` header on `/`, disable public `/docs` in production, and evolve from static revocable Bearer tokens to short-lived JWT/OIDC tokens.
5. Upgrade local text-file persistence (`local_data/` / `TELEMETRY_JSONL_PATH`) to SQLite (local) or Firestore (Cloud Run) when needed.

---

## 6. Quick Demo Commands

```bash
# Run backend tests (50/50)
cloud-agent/.venv/bin/pytest -v cloud-agent/tests

# Run golden eval suite (21/21)
cloud-agent/.venv/bin/python evals/run_evals.py

# Start Judge Sandbox locally
cd cloud-agent
ALLOW_DEV_DEFAULT_TOKEN=true .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8080
# Open http://127.0.0.1:8080/

# Deploy to Google Cloud Run (with Secret Manager)
export GOOGLE_CLOUD_PROJECT="your-project-id"
export GEMINI_API_KEY_SECRET="gemini-api-key"
bash scripts/deploy_cloud_run.sh
```
