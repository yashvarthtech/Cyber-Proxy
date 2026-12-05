import { NextResponse } from "next/server";
import { metric } from "@vercel/functions";
import { z } from "zod";
import { evaluateTelemetryAnomaly } from "@/lib/anomaly";
import { checkRateLimit, getClientIp, redactSecrets } from "@/lib/security";
import { triggerFullAutonomousPipeline } from "@/lib/sentinel-runner";
import { findWebsiteByApiKey, generateId, getState, saveState } from "@/lib/store";

const TelemetryIngestSchema = z.object({
  statusCode: z.number().int().min(0).max(599).default(200),
  latencyMs: z.number().min(0).max(120_000).default(50),
  errorRatePercent: z.number().min(0).max(100).default(0),
  rps: z.number().min(0).max(1_000_000).default(100),
  cpuPercent: z.number().min(0).max(100).default(25),
  memoryPercent: z.number().min(0).max(100).default(40),
  logs: z
    .array(
      z.object({
        level: z.enum(["INFO", "WARN", "ERROR", "FATAL"]).default("INFO"),
        service: z.string().max(80).default("external-app"),
        message: z.string().max(1000),
        stackTrace: z.string().max(3000).optional(),
      })
    )
    .max(25)
    .optional()
    .default([]),
});

function extractApiKey(request: Request): string | null {
  const headerKey = request.headers.get("x-cyberproxy-key");
  if (headerKey) return headerKey.trim();
  const auth = request.headers.get("authorization");
  if (auth?.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return null;
}

export async function POST(request: Request) {
  const apiKey = extractApiKey(request);
  if (!apiKey) {
    return NextResponse.json(
      { error: "Missing API key. Supply x-cyberproxy-key or Authorization: Bearer <key>." },
      { status: 401 }
    );
  }

  const ip = getClientIp(request);
  const rate = checkRateLimit(`telemetry:${ip}:${apiKey.slice(0, 12)}`, 60, 60_000);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Telemetry rate limit exceeded." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSec) } }
    );
  }

  const website = findWebsiteByApiKey(apiKey);
  if (!website) {
    return NextResponse.json(
      { error: "Invalid Cyber Proxy API key." },
      { status: 403 }
    );
  }

  const body = await request.json().catch(() => null);
  const parsed = TelemetryIngestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid telemetry payload", issues: parsed.error.issues },
      { status: 400 }
    );
  }

  const state = getState();
  const now = new Date().toISOString();
  const data = parsed.data;

  website.lastCheckedAt = now;
  website.lastStatusCode = data.statusCode;
  website.lastLatencyMs = data.latencyMs;
  website.errorRatePercent = data.errorRatePercent;
  website.rps = data.rps;
  website.cpuPercent = data.cpuPercent;
  website.memoryPercent = data.memoryPercent;

  for (const logItem of data.logs) {
    state.logs.push({
      id: generateId("log"),
      ownerId: website.ownerId,
      websiteId: website.id,
      timestamp: now,
      level: logItem.level,
      service: logItem.service,
      message: redactSecrets(logItem.message),
      stackTrace: logItem.stackTrace ? redactSecrets(logItem.stackTrace) : undefined,
    });
  }

  const anomaly = evaluateTelemetryAnomaly(
    website,
    state.telemetry.filter((t) => t.ownerId === website.ownerId),
    {
      statusCode: data.statusCode,
      latencyMs: data.latencyMs,
      errorRatePercent: data.errorRatePercent,
      rps: data.rps,
      cpuPercent: data.cpuPercent,
      memoryPercent: data.memoryPercent,
    },
    state.logs.filter((l) => l.ownerId === website.ownerId).slice(-20)
  );

  website.status = !anomaly.isAnomaly
    ? "healthy"
    : anomaly.severity === "P1-Critical"
      ? "critical"
      : "degraded";

  const point = {
    id: generateId("tel"),
    ownerId: website.ownerId,
    websiteId: website.id,
    timestamp: now,
    latencyMs: data.latencyMs,
    statusCode: data.statusCode,
    errorRatePercent: data.errorRatePercent,
    rps: data.rps,
    cpuPercent: data.cpuPercent,
    memoryPercent: data.memoryPercent,
    anomalyScore: anomaly.anomalyScore,
    isAnomaly: anomaly.isAnomaly,
  };
  state.telemetry.push(point);
  saveState(state);

  metric("cyberproxy.telemetry.ingested", 1, {
    outcome: anomaly.isAnomaly ? "anomaly" : "ok",
  });

  const activeIncident = state.incidents.find(
    (inc) =>
      inc.websiteId === website.id &&
      inc.ownerId === website.ownerId &&
      (inc.status === "investigating" ||
        inc.status === "awaiting_approval" ||
        inc.status === "remediating" ||
        inc.status === "verifying")
  );

  let incident = activeIncident;
  if (anomaly.isAnomaly && !activeIncident) {
    const origin = new URL(request.url).origin;
    incident = await triggerFullAutonomousPipeline({
      website,
      anomaly,
      baseOrigin: origin,
    });
  }

  return NextResponse.json({
    ok: true,
    websiteId: website.id,
    anomaly,
    incidentId: incident?.id ?? null,
    incidentStatus: incident?.status ?? null,
  });
}
