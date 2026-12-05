import { GoogleGenAI } from "@google/genai";
import { metric } from "@vercel/functions";
import { z } from "zod";
import type { AnomalyAssessment } from "./anomaly";
import { redactSecrets } from "./security";
import { generateId } from "./store";
import type { ActionType, CodeFixPatch, LogEntry, MonitoredWebsite, RemediationAction } from "./types";

const ActionSchema = z.object({
  actionType: z.enum(["restart_worker", "enable_rate_limiter", "scale_replicas", "clear_cache_and_pool", "apply_hotfix_patch", "rollback_deployment"]),
  title: z.string(),
  description: z.string(),
  riskLevel: z.enum(["low", "medium", "high"]),
  requiresApproval: z.boolean(),
  rollbackPlan: z.string(),
  commandOrPayload: z.string(),
});

const DiagnosisSchema = z.object({
  title: z.string(),
  rootCause: z.string(),
  confidenceScore: z.number().min(0).max(100),
  aiEvaluationScore: z.number().min(0).max(100),
  impactAssessment: z.string(),
  executiveSummary: z.string(),
  costAndReliabilityNote: z.string(),
  codeFix: z.object({
    filePath: z.string(),
    language: z.string(),
    issueSummary: z.string(),
    buggySnippet: z.string(),
    fixedSnippet: z.string(),
    explanation: z.string(),
  }),
  remediationActions: z.array(ActionSchema).min(1).max(3),
});

export interface AiDiagnosisResult {
  title: string;
  rootCause: string;
  confidenceScore: number;
  aiEvaluationScore: number;
  impactAssessment: string;
  executiveSummary: string;
  costAndReliabilityNote: string;
  codeFix: CodeFixPatch;
  remediationPlan: RemediationAction[];
  aiEngine: "gemini-4-hydrogen" | "heuristic-fallback";
  durationMs: number;
}

const JSON_SCHEMA = {
  type: "object",
  properties: {
    title: { type: "string" },
    rootCause: { type: "string" },
    confidenceScore: { type: "number" },
    aiEvaluationScore: { type: "number" },
    impactAssessment: { type: "string" },
    executiveSummary: { type: "string" },
    costAndReliabilityNote: { type: "string" },
    codeFix: {
      type: "object",
      properties: {
        filePath: { type: "string" }, language: { type: "string" }, issueSummary: { type: "string" },
        buggySnippet: { type: "string" }, fixedSnippet: { type: "string" }, explanation: { type: "string" },
      },
      required: ["filePath", "language", "issueSummary", "buggySnippet", "fixedSnippet", "explanation"],
    },
    remediationActions: {
      type: "array",
      items: {
        type: "object",
        properties: {
          actionType: { type: "string", enum: ["restart_worker", "enable_rate_limiter", "scale_replicas", "clear_cache_and_pool", "apply_hotfix_patch", "rollback_deployment"] },
          title: { type: "string" }, description: { type: "string" },
          riskLevel: { type: "string", enum: ["low", "medium", "high"] },
          requiresApproval: { type: "boolean" }, rollbackPlan: { type: "string" }, commandOrPayload: { type: "string" },
        },
        required: ["actionType", "title", "description", "riskLevel", "requiresApproval", "rollbackPlan", "commandOrPayload"],
      },
    },
  },
  required: ["title", "rootCause", "confidenceScore", "aiEvaluationScore", "impactAssessment", "executiveSummary", "costAndReliabilityNote", "codeFix", "remediationActions"],
};

function makeAction(actionType: ActionType, title: string, description: string, riskLevel: "low" | "medium" | "high", requiresApproval: boolean, rollbackPlan: string, payload: Record<string, unknown>): RemediationAction {
  return { id: generateId("act"), actionType, title, description, riskLevel, requiresApproval, executed: false, rollbackPlan, commandOrPayload: JSON.stringify(payload) };
}

function buildFallback(w: MonitoredWebsite, a: AnomalyAssessment, logs: LogEntry[]): Omit<AiDiagnosisResult, "aiEngine" | "durationMs"> {
  const err = logs.find((l) => l.level === "ERROR" || l.level === "FATAL");
  if (a.category === "high_traffic") {
    return {
      title: `Traffic Surge & Rate Saturation on ${w.name}`,
      rootCause: `Traffic surged to ${Math.round(w.rps)} req/s (Z=${a.zScores.rps}σ), exhausting worker capacity (HTTP ${w.lastStatusCode}).`,
      confidenceScore: 93, aiEvaluationScore: 94,
      impactAssessment: `${w.errorRatePercent.toFixed(1)}% requests throttled (${w.lastLatencyMs}ms p95).`,
      executiveSummary: `Cyber Proxy mitigated a ${Math.round(w.rps)} req/s burst on ${w.name} via edge rate-limiting and replica autoscaling.`,
      costAndReliabilityNote: "Edge rate-limiting drops burst floods before compute scaling cost.",
      codeFix: {
        filePath: "src/middleware/rateLimit.ts", language: "typescript",
        issueSummary: "Unbounded request burst saturating worker pool.",
        buggySnippet: `export async function handleRequest(req: Request) {\n  return forwardToOrigin(req);\n}`,
        fixedSnippet: `export async function handleRequest(req: Request) {\n  const ip = req.headers.get("x-forwarded-for") ?? "unknown";\n  if (!(await slidingWindowLimit(ip, { maxRpm: 120 }))) return new Response("Rate limit exceeded", { status: 429 });\n  return forwardToOrigin(req);\n}`,
        explanation: "Adds per-IP sliding-window throttling at the proxy edge.",
      },
      remediationPlan: [
        makeAction("enable_rate_limiter", "Activate Sliding-Window Rate Limiter", "Cap abusive bursts at 120 req/min/IP.", "low", false, "Disable edge rate-limiter flag.", { action: "enable_rate_limiter", limitRpm: 120 }),
        makeAction("scale_replicas", `Scale Replicas (${w.replicas} → ${w.replicas + 2})`, "Add 2 warm replicas to drain queued traffic.", "medium", false, `Scale back to ${w.replicas}.`, { action: "scale_replicas", replicas: w.replicas + 2 }),
      ],
    };
  }
  if (a.category === "bad_deployment") {
    return {
      title: `Regression in Release ${w.version} Causing HTTP 500`,
      rootCause: err?.message ?? `Deployment ${w.version} introduced an unhandled TypeError on checkout path.`,
      confidenceScore: 95, aiEvaluationScore: 95,
      impactAssessment: `${w.errorRatePercent.toFixed(1)}% of requests failing with HTTP 500.`,
      executiveSummary: `Correlated HTTP 500 spike with ${w.version}. Human approval required before production rollback.`,
      costAndReliabilityNote: "Fast rollback eliminates retry-storm compute waste.",
      codeFix: {
        filePath: "src/app/api/checkout/route.ts", language: "typescript",
        issueSummary: "Missing null-guard on cart.promoDiscount.",
        buggySnippet: `const discount = cart.promoDiscount.amountCents;\nconst total = cart.subtotalCents - discount;`,
        fixedSnippet: `const discount = cart.promoDiscount?.amountCents ?? 0;\nconst total = Math.max(0, cart.subtotalCents - discount);`,
        explanation: "Safely defaults missing promoDiscount metadata to 0.",
      },
      remediationPlan: [
        makeAction("rollback_deployment", `Rollback ${w.version} → v2.4.0`, "Revert active release to verified stable v2.4.0 (High Risk).", "high", true, `Re-promote ${w.version} once fixed.`, { action: "rollback_deployment", targetVersion: "v2.4.0" }),
      ],
    };
  }
  if (a.category === "memory_leak") {
    return {
      title: `Heap Exhaustion (${Math.round(w.memoryPercent)}%) on ${w.name}`,
      rootCause: err?.message ?? `Unbounded cache growth pushed memory to ${Math.round(w.memoryPercent)}%, causing GC stalls.`,
      confidenceScore: 91, aiEvaluationScore: 92,
      impactAssessment: `Latency degraded (${w.lastLatencyMs}ms) with ${w.errorRatePercent.toFixed(1)}% HTTP 503.`,
      executiveSummary: `Identified critical memory exhaustion (${Math.round(w.memoryPercent)}%) and executed cache purge + rolling restart.`,
      costAndReliabilityNote: "Bounded LRU caching prevents OOM crashes without oversized RAM tiers.",
      codeFix: {
        filePath: "src/lib/sessionCache.ts", language: "typescript",
        issueSummary: "Unbounded Map retaining stale request payloads.",
        buggySnippet: `const cache = new Map();\nexport const cacheSet = (k: string, v: unknown) => cache.set(k, v);`,
        fixedSnippet: `const cache = new Map();\nexport function cacheSet(k: string, v: unknown) {\n  if (cache.size >= 500) cache.delete(cache.keys().next().value);\n  cache.set(k, v);\n}`,
        explanation: "Caps cache at 500 entries with eviction to prevent heap growth.",
      },
      remediationPlan: [
        makeAction("clear_cache_and_pool", "Flush Stale Cache & Buffers", "Evict expired heap cache entries safely.", "low", false, "Cache repopulates lazily.", { action: "clear_cache_and_pool" }),
        makeAction("restart_worker", "Rolling Worker Restart", "Zero-downtime recycle to reclaim heap.", "medium", false, "Standby remains active until healthy.", { action: "restart_worker" }),
      ],
    };
  }
  return {
    title: `Service Failure (HTTP ${w.lastStatusCode}) & Pool Exhaustion on ${w.name}`,
    rootCause: err?.message ?? `Connection pool exhaustion caused HTTP ${w.lastStatusCode} errors and ${w.lastLatencyMs}ms latency.`,
    confidenceScore: 90, aiEvaluationScore: 93,
    impactAssessment: `Critical outage: ${w.errorRatePercent.toFixed(1)}% failed requests.`,
    executiveSummary: `Correlated HTTP ${w.lastStatusCode} errors with pool saturation, drained pool, and restarted worker.`,
    costAndReliabilityNote: "Bounded pools + circuit breaking prevent cascading DB lockups.",
    codeFix: {
      filePath: "src/lib/dbPool.ts", language: "typescript",
      issueSummary: "Missing connection timeout and guaranteed release.",
      buggySnippet: `const pool = createPool({ max: 100 });\nexport async function query(sql: string) {\n  const conn = await pool.connect();\n  return conn.query(sql);\n}`,
      fixedSnippet: `const pool = createPool({ max: 25, connectionTimeoutMillis: 2500 });\nexport async function query(sql: string) {\n  const conn = await pool.connect();\n  try { return await conn.query(sql); } finally { conn.release(); }\n}`,
      explanation: "Adds 2.5s timeout and guaranteed connection release in finally block.",
    },
    remediationPlan: [
      makeAction("clear_cache_and_pool", "Drain & Reset Connection Pool", "Clear hung idle connections and re-initialize pool.", "low", false, "Pool auto-reconnects.", { action: "clear_cache_and_pool" }),
      makeAction("restart_worker", "Restart Unhealthy Worker", "Recycle wedged worker with circuit-breaker guard.", "medium", false, "Fallback to standby replica.", { action: "restart_worker" }),
    ],
  };
}

export async function runAiIncidentDiagnosis(params: {
  website: MonitoredWebsite;
  anomaly: AnomalyAssessment;
  logs: LogEntry[];
  geminiApiKey?: string;
}): Promise<AiDiagnosisResult> {
  const startedAt = performance.now();
  const { website, anomaly, logs, geminiApiKey } = params;
  const effectiveKey = geminiApiKey?.trim() || process.env.GEMINI_API_KEY;

  if (!effectiveKey) {
    return { ...buildFallback(website, anomaly, logs), aiEngine: "heuristic-fallback", durationMs: Math.round(performance.now() - startedAt) };
  }

  try {
    const client = new GoogleGenAI({ apiKey: effectiveKey });
    const prompt = [
      `Target: ${website.name} (${website.url}) [${website.environment}, ${website.version}, replicas=${website.replicas}]`,
      `Metrics: HTTP ${website.lastStatusCode}, latency=${website.lastLatencyMs}ms, err=${website.errorRatePercent}%, rps=${website.rps}, cpu=${website.cpuPercent}%, mem=${website.memoryPercent}%`,
      `Anomaly: score=${anomaly.anomalyScore}/10, severity=${anomaly.severity}, category=${anomaly.category}`,
      `Signals: ${anomaly.signals.join("; ")}`,
      `Dependencies: ${website.dependencies.map((d) => `${d.name}(${d.status},${d.latencyMs}ms)`).join(", ")}`,
      `Logs:\n${logs.slice(0, 6).map((l) => `[${l.level}] ${redactSecrets(l.message)}`).join("\n")}`,
      `Return JSON with root cause, codeFix, 1-3 actions (actionType in restart_worker|enable_rate_limiter|scale_replicas|clear_cache_and_pool|apply_hotfix_patch|rollback_deployment; set requiresApproval=true for high risk/rollback_deployment), confidenceScore, aiEvaluationScore.`,
    ].join("\n");

    const interaction = await client.interactions.create({
      model: "gemini-4-hydrogen",
      system_instruction: "You are Cyber Proxy's Principal Autonomous SRE AI Agent. Return valid JSON matching the schema.",
      input: prompt,
      store: false,
      response_format: { type: "text", mime_type: "application/json", schema: JSON_SCHEMA },
    });

    if (!interaction.output_text) throw new Error("Empty Gemini response");
    const parsed = DiagnosisSchema.parse(JSON.parse(interaction.output_text));
    const durationMs = Math.round(performance.now() - startedAt);
    metric("cyberproxy.ai.diagnosis", 1, { engine: "gemini-4-hydrogen", outcome: "success" });
    metric("cyberproxy.ai.duration_ms", durationMs, { engine: "gemini-4-hydrogen" });

    return {
      ...parsed,
      confidenceScore: Math.round(parsed.confidenceScore),
      aiEvaluationScore: Math.round(parsed.aiEvaluationScore),
      remediationPlan: parsed.remediationActions.map((act) => {
        const high = act.riskLevel === "high" || act.actionType === "rollback_deployment";
        return {
          id: generateId("act"),
          actionType: act.actionType as ActionType,
          title: act.title,
          description: act.description,
          riskLevel: high ? "high" : act.riskLevel,
          requiresApproval: website.requireApprovalForHighRisk && high ? true : act.requiresApproval,
          executed: false,
          rollbackPlan: act.rollbackPlan,
          commandOrPayload: act.commandOrPayload,
        };
      }),
      aiEngine: "gemini-4-hydrogen",
      durationMs,
    };
  } catch (err) {
    metric("cyberproxy.ai.diagnosis", 1, { engine: "heuristic-fallback", outcome: "fallback" });
    console.warn("[CyberProxy AI] Fallback:", err instanceof Error ? err.message : err);
    return { ...buildFallback(website, anomaly, logs), aiEngine: "heuristic-fallback", durationMs: Math.round(performance.now() - startedAt) };
  }
}
