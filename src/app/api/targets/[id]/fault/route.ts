import { NextResponse } from "next/server";
import { z } from "zod";
import { getCurrentSession } from "@/lib/auth";
import { checkRateLimit, getClientIp } from "@/lib/security";
import { probeAndMaybeHealWebsite } from "@/lib/sentinel-runner";
import {
  generateId,
  getState,
  recordAuditEvent,
  saveState,
  setSandboxFault,
} from "@/lib/store";
import type { FaultType } from "@/lib/types";

const FaultSchema = z.object({
  fault: z.enum([
    "none",
    "500_server_error",
    "high_traffic_spike",
    "memory_leak",
    "bad_deployment",
    "dependency_timeout",
  ]),
  autoScan: z.boolean().default(true),
});

function buildFaultLogs(siteName: string, fault: FaultType): {
  level: "ERROR" | "FATAL" | "WARN" | "INFO";
  message: string;
  stackTrace?: string;
} {
  switch (fault) {
    case "500_server_error":
      return {
        level: "FATAL",
        message: "PoolExhaustedError: Postgres connection pool saturated (25/25 active, 84 queued)",
        stackTrace:
          "at Pool.connect (src/lib/dbPool.ts:4:18)\n    at processOrder (src/app/api/checkout/route.ts:42:21)",
      };
    case "high_traffic_spike":
      return {
        level: "ERROR",
        message: "Traffic burst 2,480 req/s exceeded worker threshold (HTTP 429 / event-loop lag 2,310ms)",
        stackTrace:
          "at handleRequest (src/middleware/rateLimit.ts:3:9) — unthrottled burst from AS14061",
      };
    case "memory_leak":
      return {
        level: "ERROR",
        message: "V8 Heap utilization reached 96% (3.84GB / 4.0GB) — major GC pause 1,890ms",
        stackTrace:
          "at cacheSet (src/lib/sessionCache.ts:3:17) — Map size 148,920 entries without eviction",
      };
    case "bad_deployment":
      return {
        level: "FATAL",
        message: "TypeError: Cannot read properties of undefined (reading 'amountCents') in v2.4.1-canary",
        stackTrace:
          "at calculateTotal (src/app/api/checkout/route.ts:19:38)\n    at POST (src/app/api/checkout/route.ts:11:12)",
      };
    case "dependency_timeout":
      return {
        level: "ERROR",
        message: "Upstream gateway timeout (ETIMEDOUT after 3,120ms) reaching settlement provider",
        stackTrace: "at fetchSettlement (src/lib/settlement.ts:28:11)",
      };
    default:
      return {
        level: "INFO",
        message: `${siteName} restored to baseline state`,
      };
  }
}

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const rate = checkRateLimit(`fault:${session.sub}`, 30, 60_000);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Fault injection rate limit exceeded." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSec) } }
    );
  }

  const { id } = await context.params;
  const body = await request.json().catch(() => null);
  const parsed = FaultSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid fault payload", issues: parsed.error.issues },
      { status: 400 }
    );
  }

  const state = getState();
  const exists = state.websites.find((w) => w.id === id);
  if (!exists) {
    return NextResponse.json({ error: "Target website not found" }, { status: 404 });
  }
  if (exists.ownerId !== session.sub) {
    recordAuditEvent({
      ownerId: session.sub,
      eventType: "UNAUTHORIZED_ACCESS_BLOCKED",
      severity: "critical",
      actor: session.email,
      ipAddress: getClientIp(request),
      detail: `Blocked cross-tenant fault injection on ${id}`,
    });
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const updated = setSandboxFault(id, session.sub, parsed.data.fault);
  if (!updated) {
    return NextResponse.json({ error: "Target website not found" }, { status: 404 });
  }

  const logTemplate = buildFaultLogs(updated.name, parsed.data.fault);
  state.logs.push({
    id: generateId("log"),
    ownerId: session.sub,
    websiteId: updated.id,
    timestamp: new Date().toISOString(),
    level: logTemplate.level,
    service: updated.name,
    message: logTemplate.message,
    stackTrace: logTemplate.stackTrace,
  });
  saveState(state);

  if (parsed.data.autoScan) {
    const origin = new URL(request.url).origin;
    const probeResult = await probeAndMaybeHealWebsite(
      updated.id,
      session.sub,
      origin
    );
    return NextResponse.json(probeResult);
  }

  return NextResponse.json({ website: updated });
}
