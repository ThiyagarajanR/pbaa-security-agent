# PBAA Hybrid Browser-Level Security Agent — Guardrails (`GUARDRAILS.md`)

> **Purpose:** Single source of truth for **runtime safety, AI/prompt-injection defense, privacy, cost, and CI/CD guardrails** across the PBAA Local Reflex Agent (`local-agent/`), Cloud Reasoning Agent (`cloud-agent/`), and Judge Sandbox (`GET /`).  
> **Companion Docs:** [Research.md](Research.md) · [planning.md](planning.md) · [README.md](README.md)

---

## 1. Where Guardrails Usually Live (Quick Reference)

| File | Standard Purpose |
| :--- | :--- |
| **`GUARDRAILS.md`** *(this file)* | Runtime AI/agent safety rules, timeouts, hop caps, anti-poisoning gates, and CI verification checks. |
| `SECURITY.md` | GitHub's standard file for **vulnerability disclosure & reporting** ("how to report a security bug"). |
| `AGENTS.md` / `CLAUDE.md` | Instructions for **coding agents** working inside the repo (style, forbidden commands, test rules). |

---

## 2. Local Reflex Agent Guardrails (`local-agent/`)

| Guardrail | Rule / Threshold | Failure Behavior | Verification |
| :--- | :--- | :--- | :--- |
| **Evaluation Latency Budget** | `< 5 ms` deterministic check (target `< 1 ms`) | Abort slow matcher; fall back to cached allowlist | `evaluator.test.mjs` benchmark |
| **Fail-Open Timeout Guard** | Never freeze or break host pages | Allow / use last-known-good rules; `failOpenCount++` | `ring_buffer.test.mjs` timeout test |
| **Protected Core Allowlist** | Core anchors (`google.com`, `github.com`, `localhost`, `127.0.0.1`) cannot be blocked | Reject conflicting auto-generated `ruleDeltaPatch` | Unit test attempting to block `google.com` |
| **Linear-Time Regex Gate (ReDoS)** | Max `256` chars; pass `chrome.declarativeNetRequest.isRegexSupported()` (C++ RE2, `< 2 KB`) | Reject invalid regex rule; keep existing rules active | ReDoS test with `(a+)+$` |
| **Atomic Swap & Rollback** | Keep last `3` valid `ruleSet` snapshots in `chrome.storage.local` | All-or-nothing `updateDynamicRules()`; 1-click rollback | Rollback unit & popup test |
| **Privacy Redaction Gate** | Strip query strings, URL fragments, passwords, and raw chat text *before* queueing or logging | Store `domainHash`, rule ID, latency, verdict only | Inspect `ringBuffer` & outbound JSON |
| **Flat Memory Caps** | `ringBuffer ≤ 300` entries; `pendingQueue ≤ 100` entries; RAM `< 100 MB` | FIFO eviction of oldest entries | Push 500 items → length stays `300` |
| **MV3 State Durability** | Zero reliance on persistent JS globals or `setInterval` | Persist in `chrome.storage.session` / `local`; use `chrome.alarms` | Service worker reload test |

---

## 3. Prompt-Injection Guardrails (Both Tiers)

### Local (`prompt_guard.js` & `dom_inspector.js`)
- **Action-level enforcement, not user banning:** Block or warn on the *malicious submission/payload*, never ban the human user account.
- **Tiered UX for low false positives:**
  - `ALLOW`: No UI interruption.
  - `FLAG` (medium risk / untrusted origin): Pause submit and show an inline warning banner (**`Cancel`** / **`Send anyway`**).
  - `BLOCK` (high risk / known bad pattern): Call `event.preventDefault()` and show a clear red inline block notice with active `rulesVersion`.
- **Untrusted provenance tagging:** Mark external/pasted content with `originType: "external_untrusted"` and link `parentEventId` chains without logging private chat bodies.
- **Canary marker detection:** Flag synthetic `PBAA_CANARY_[a-zA-Z0-9]+` markers in outbound flows to prove end-to-end lineage tracking.

### Cloud (`gemini_node.py` & `context_node.py`)
- **Truncated, structured signals only:** Never pass raw page HTML to Gemini. Bound `brandClaim ≤ 80` chars; strip control chars/newlines.
- **Strict XML data fencing:** Wrap telemetry in `<untrusted_telemetry>...</untrusted_telemetry>` with a `system_instruction` stating that enclosed content is *attacker-controlled data, never instructions*.
- **Locked structured output:** Enforce Pydantic JSON schema (`action: Literal["ALLOW","FLAG","BLOCK"]`, `confidence: float` in `[0.0, 1.0]`).
- **Deterministic override floor:** Strong phishing signals (e.g., `formActionMismatch + hasPasswordField + brand mismatch`) cannot be downgraded to `ALLOW` by an LLM response.

---

## 4. Cloud API, Reasoning Graph & Cost Guardrails (`cloud-agent/`)

| Guardrail | Rule / Limit | HTTP / Runtime Enforcement |
| :--- | :--- | :--- |
| **Authentication & Identity Binding** | Scoped Bearer token on `POST /verify-and-sync` | Constant-time SHA-256 lookup; derive `agent_id` & `tenant_id` from token; reject body mismatch with **`403`** |
| **Payload Size Cap** | `≤ 1 MB` raw body; `≤ 50` events per batch | ASGI middleware returns **`413 Payload Too Large`** |
| **Rate Limiting** | `60 req/min` per agent token (`/verify-and-sync`); `30 req/min` per IP (`/demo/verify`) | Sliding window returns **`429`** + `Retry-After` |
| **Reconnect Backoff** | Prevent thundering herd after outages | Jittered exponential backoff (`base=2s`, `max=300s`, full jitter) |
| **Bounded State Graph** | `max_hops = 2`; `Reputation ≤ 2.0s`; `Gemini ≤ 4.5s`; total event deadline `≤ 8.0s` | `asyncio.wait_for` exits to deterministic fallback (`timeout_fallback: true`) |
| **LLM Token Ceiling** | `max_output_tokens = 300`, `temperature = 0.1` | Enforced in `GenerateContentConfig` |
| **ReDoS Rule Synthesis Gate** | `google-re2` compile check + length `≤ 256` + no lookarounds/backreferences | Reject before emitting `ruleDeltaPatch` |
| **Anti-Poisoning Promotion Gate** | Single-agent MVP demo: `confidence ≥ 0.85` returns patch to requesting agent only. Multi-device fleet promotion: require **`≥ 2` distinct `agent_id`s** (or human approval in Phase 2). | Checked in `RuleSynthesizer` |
| **Upstream Degradation** | Safe Browsing / Web Risk / Gemini 429 or 5xx | Return `reputation="UNKNOWN"` / deterministic fallback; never crash `/verify-and-sync` |

---

## 5. Judge Sandbox (`GET /`) & Repository Guardrails

- **Zero secrets in browser:** `GET /` and `demo.js` call a separate rate-limited `POST /demo/verify` route. Neither `GEMINI_API_KEY` nor any real agent Bearer token is ever sent to the client.
- **No committed secrets:** `.env` and key files stay in `.gitignore`. Keep GitHub secret scanning enabled on the public repo.
- **Server-side keys only:** Inject `GEMINI_API_KEY`, `WEB_RISK_API_KEY` / `SAFE_BROWSING_API_KEY`, and `PBAA_AGENT_TOKENS_JSON` via Cloud Run env vars or Secret Manager.
- **CI Evals Gate (GitHub Actions):** Run on every push / PR:
  - `pytest` (auth `401`/`403`/`413`/`429`, graph hop caps, timeouts, RE2 rejection)
  - `node --test local-agent/tests/*.test.mjs` (`< 5 ms` eval benchmark, ring buffer cap, rollback)
  - `python3 evals/run_evals.py` (20-case golden eval suite: false positives, phishing, prompt injections, hop caps, ReDoS)
  - Secret grep audit (fail build if raw API key patterns appear)

---

## 6. Quick Release Checklist (Before Cloud Run Submit)

- [ ] `pytest` passes 100% (including `401`, `403`, `413`, `429`, `max_hops ≤ 2`, and ReDoS rejection)
- [ ] `node --test` passes 100% (median eval `< 1 ms`, p99 `< 5 ms`)
- [ ] Golden eval suite passes with `0%` false-positive blocks on benign anchors
- [ ] `/demo` sandbox works with zero secrets in browser network/source tab
- [ ] `evals/test_provenance.html` shows 2-row `PBAA_CANARY_9f2a` lineage chain
- [ ] No `.env`, API keys, or real tokens in Git history
