# PBAA Hybrid Browser-Level Security Agent

A two-tier, privacy-first, agentic browser security system implementing a **Perceive → Decide → Act → Adapt** loop without requiring a local LLM, vector database, or continuous retraining.

- **20% Local Reflex Agent (`local-agent/`):** Chrome **Manifest V3** extension providing `< 5 ms` deterministic URL/DOM/prompt-injection checks, `chrome.declarativeNetRequest` C++ blocking, a 300-entry rolling circular buffer in `chrome.storage.session`, a fail-open timeout guard, and atomic `ruleDeltaPatch` application with rollback.
- **80% Cloud Reasoning Agent (`cloud-agent/`):** Python **FastAPI** service deployed on **Google Cloud Run** (`/health`, `/verify-and-sync`, and an interactive zero-install Judge Sandbox at `/`). Runs a bounded state graph (`Context → Reputation → Gemini Verify → Corroboration`, hard-capped at `max_hops = 2` and `8.0 s` per event) and synthesizes RE2-validated `ruleDeltaPatch` updates.

> Architectural research & implementation rationale live in [Research.md](Research.md) and [planning.md](planning.md), grounded in Google DeepMind's **CaMeL** ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813)) taint-egress capability policy and **Gemini Indirect Prompt-Injection Defense** ([arXiv:2505.14534](https://arxiv.org/abs/2505.14534)) per-request randomized spotlighting nonces.

## Repository Layout

```text
pbaa-security-agent/
├── cloud-agent/     # FastAPI + bounded graph engine + RE2 rule synthesizer + Judge Sandbox (/)
├── local-agent/     # Chrome Manifest V3 extension (<5ms reflex, prompt_guard, DNR, ring buffer)
├── evals/           # Golden eval suite (20 cases) + PBAA_CANARY_* provenance test page
└── scripts/         # Cloud Run deploy & end-to-end 2-visit immunity demo scripts
```

## Quickstart — Cloud Reasoning Backend

```bash
cd cloud-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run unit tests
pytest -v

# Start local server (defaults to mock reputation provider + deterministic fallback if no GEMINI_API_KEY)
ALLOW_DEV_DEFAULT_TOKEN=true uvicorn app.main:app --reload --port 8080
```

Open **http://localhost:8080/** for the interactive **Judge Sandbox** (zero install required):
1. **AI Chat Prompt-Injection Simulator** — test inline Warning (`Cancel` / `Send anyway`) and Block banners.
2. **2-Visit Phishing Immunity Demo** — Visit 1 escalates to the bounded Cloud graph and receives a `ruleDeltaPatch`; Visit 2 blocks locally in `< 5 ms` with zero cloud calls.
3. **Canary Provenance Test (`PBAA_CANARY_9f2a`)** — view the 2-row `eventId → parentEventId` lineage chain.
4. **Live Trace & Patch Inspector** — inspect the exact JSON verdict, `hopCount`, `latencyMs`, and `ruleDeltaPatch`.

### Endpoints

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Public | Interactive Judge Sandbox UI |
| `GET` | `/health` | Public | Service health & active `rulesVersion` |
| `POST` | `/verify-and-sync` | `Authorization: Bearer <token>` | Production Chrome MV3 agent telemetry & patch sync |
| `POST` | `/demo/verify` | Rate-limited (per IP) | Public sandbox endpoint (no secrets exposed in browser) |

## Quickstart — Chrome MV3 Local Reflex Extension

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `local-agent/`.
3. Click the **PBAA** extension icon to view active `rulesVersion`, ring buffer count, `failOpenCount`, and the **Rollback Rule Version** button.
4. Run Node unit & latency benchmark tests:
   ```bash
   node --test local-agent/tests/*.test.mjs
   ```

## Golden Eval Suite & Canary Test

```bash
# Run 20-case golden eval suite (benign, phishing, prompt-injection, hop caps, ReDoS)
python3 evals/run_evals.py
```

Open `evals/test_provenance.html` in Chrome and click **Simulate Copying Text & Sending to Cloud** to verify the `PBAA_CANARY_9f2a` provenance chain in DevTools Console.

## Deploy to Google Cloud Run

```bash
export GOOGLE_CLOUD_PROJECT="your-project-id"
export GEMINI_API_KEY="your-gemini-api-key"
bash scripts/deploy_cloud_run.sh
```
