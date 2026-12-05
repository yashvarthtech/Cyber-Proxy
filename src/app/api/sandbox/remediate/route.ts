import { NextResponse } from "next/server";
import { metric } from "@vercel/functions";
import { safeEqual } from "@/lib/security";
import { generateId, getState, saveState } from "@/lib/store";
import type { ActionType } from "@/lib/types";

export async function POST(request: Request) {
  const apiKey =
    request.headers.get("x-cyberproxy-key") ||
    request.headers.get("authorization")?.replace(/^Bearer\s+/i, "");

  if (!apiKey) {
    return NextResponse.json({ error: "Missing remediation API key" }, { status: 401 });
  }

  const body = (await request.json().catch(() => ({}))) as {
    websiteId?: string;
    sandboxSlug?: string;
    actionType?: ActionType;
    payload?: Record<string, unknown>;
  };

  const state = getState();
  const site = state.websites.find(
    (w) =>
      safeEqual(w.apiKey, apiKey) &&
      (w.id === body.websiteId || w.sandboxSlug === body.sandboxSlug)
  );

  if (!site) {
    return NextResponse.json(
      { error: "Forbidden: Invalid API key for target remediation" },
      { status: 403 }
    );
  }

  const action = body.actionType ?? "restart_worker";
  let resultMsg = "";

  switch (action) {
    case "enable_rate_limiter":
      site.rateLimitEnabled = true;
      site.rps = Math.min(site.rps, 340);
      site.cpuPercent = Math.min(site.cpuPercent, 48);
      site.lastLatencyMs = 88;
      site.errorRatePercent = 0.8;
      site.lastStatusCode = 200;
      if (site.activeFault === "high_traffic_spike") site.activeFault = "none";
      resultMsg =
        "Adaptive sliding-window rate limiter enabled (120 req/min/IP); abusive burst dropped.";
      break;
    case "scale_replicas": {
      const targetReplicas =
        typeof body.payload?.replicas === "number"
          ? body.payload.replicas
          : site.replicas + 1;
      site.replicas = Math.min(8, Math.max(2, targetReplicas));
      site.cpuPercent = 31;
      site.lastLatencyMs = 54;
      site.errorRatePercent = 0.1;
      site.lastStatusCode = 200;
      site.activeFault = "none";
      resultMsg = `Autoscaled service to ${site.replicas} healthy replicas.`;
      break;
    }
    case "clear_cache_and_pool":
      site.memoryPercent = 42;
      site.cpuPercent = 29;
      site.lastLatencyMs = 52;
      site.errorRatePercent = 0.2;
      site.lastStatusCode = 200;
      if (
        site.activeFault === "500_server_error" ||
        site.activeFault === "memory_leak" ||
        site.activeFault === "dependency_timeout"
      ) {
        site.activeFault = "none";
      }
      resultMsg =
        "Flushed stale heap cache and drained/re-initialized database connection pool.";
      break;
    case "restart_worker":
      site.activeFault = "none";
      site.status = "healthy";
      site.lastStatusCode = 200;
      site.lastLatencyMs = 46;
      site.errorRatePercent = 0.1;
      site.cpuPercent = 25;
      site.memoryPercent = 41;
      resultMsg = "Graceful rolling restart completed; worker processes healthy.";
      break;
    case "apply_hotfix_patch":
      site.activeFault = "none";
      site.status = "healthy";
      site.lastStatusCode = 200;
      site.lastLatencyMs = 48;
      site.errorRatePercent = 0.0;
      resultMsg = "Hotfix patch verified and applied to active worker runtime.";
      break;
    case "rollback_deployment":
      site.activeFault = "none";
      site.version = "v2.4.0";
      site.status = "healthy";
      site.lastStatusCode = 200;
      site.lastLatencyMs = 44;
      site.errorRatePercent = 0.0;
      site.cpuPercent = 24;
      site.memoryPercent = 42;
      resultMsg = "Rolled back canary deployment to verified stable release v2.4.0.";
      break;
  }

  site.dependencies = site.dependencies.map((d) => ({
    ...d,
    status: "healthy",
    latencyMs: Math.min(d.latencyMs, 28),
  }));

  state.logs.push({
    id: generateId("log"),
    ownerId: site.ownerId,
    websiteId: site.id,
    timestamp: new Date().toISOString(),
    level: "INFO",
    service: site.name,
    message: `[Remediation Hook Executed] ${action}: ${resultMsg}`,
  });
  saveState(state);

  metric("cyberproxy.remediation.executed", 1, { action, outcome: "success" });

  return NextResponse.json({
    ok: true,
    action,
    message: resultMsg,
    websiteStatus: site.status,
  });
}
