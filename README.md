# Cyber Proxy — Project Sentinel (TRIVORA 2026)

An AI-powered **Autonomous Operations & Self-Healing Sentinel** built with Next.js, TypeScript, Tailwind CSS, Vercel Custom Metrics (`@vercel/functions`), and Google Gemini (`@google/genai`, `gemini-4-hydrogen`).

## What Cyber Proxy Does

1. **Monitors External Websites via API Key**:
   - Connect any website (`https://...`) with an API key (`x-cyberproxy-key` / `Authorization: Bearer`) and optional authorized remediation webhook.
   - Performs active HTTP probes (latency, status code, error scan) and exposes `POST /api/v1/telemetry` for real-time log, stack-trace, and resource ingestion.
2. **Statistical Anomaly Detection (`src/lib/anomaly.ts`)**:
   - Computes rolling Z-scores across latency, RPS traffic, CPU, heap memory, and HTTP 4xx/5xx error rates to separate normal variance from real incidents.
3. **Multi-Agent Gemini AI Root-Cause Analysis & Code Patching (`src/lib/ai-engine.ts`)**:
   - Uses `@google/genai` (`gemini-4-hydrogen` via the Interactions API with JSON Schema `response_format`) to correlate logs, metrics, and dependency graphs, pinpoint root cause, generate an actionable code-fix diff, and score confidence/evaluation.
   - Includes a deterministic heuristic fallback if offline or API key is absent.
4. **Autonomous Self-Healing with Safeguards (`src/lib/sentinel-runner.ts`)**:
   - Low/medium-risk fixes (`enable_rate_limiter`, `scale_replicas`, `clear_cache_and_pool`, `restart_worker`) execute automatically via the target's API-key-authenticated remediation webhook.
   - High-risk operations (`rollback_deployment`) pause at a **Human-in-the-Loop Safeguard Approval Gate** before execution.
5. **Recovery Verification & Final Report Dispatch**:
   - Automatically re-probes the target post-remediation to verify HTTP 200 and latency recovery, then generates and delivers a full Markdown/JSON/Webhook report to the **Reports & Webhook Inbox** (plus Slack/Discord/custom webhooks).

## Getting Started

```bash
npm install
# Optional: set GEMINI_API_KEY in .env.local (or in the UI Reports & AI settings)
npm run dev
```

Open `http://localhost:3000`.

## Reproducible Demonstration Walkthrough

1. Select **NexusPay Checkout API** (live built-in target microservice at `/api/sandbox/nexuspay`).
2. Click **500 DB Pool Crash (Auto-Heal)** or **High Traffic 12x Spike (Auto-Heal)** to inject a live failure.
3. Cyber Proxy probes the target, detects the anomaly, runs Gemini 4 Hydrogen root-cause analysis & code-fix generation, executes the authorized remediation webhook (`/api/sandbox/remediate`) using the target's API key, verifies HTTP 200 recovery, and delivers the final report to **Reports & Webhook Inbox**.
4. Click **Bad Deploy v2.4.1 (Approval Gate)** to test the **Safeguard Policy Gate** requiring human operator approval before rolling back to `v2.4.0`.
5. Click **Connect Website (API Key)** to add any external website or stream logs via `POST /api/v1/telemetry`.
