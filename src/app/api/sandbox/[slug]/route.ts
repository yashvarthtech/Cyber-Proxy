import { NextResponse } from "next/server";
import { safeEqual } from "@/lib/security";
import { getState } from "@/lib/store";

export async function GET(
  request: Request,
  context: { params: Promise<{ slug: string }> }
) {
  const { slug } = await context.params;
  const state = getState();

  const suppliedKey =
    request.headers.get("x-cyberproxy-key") ||
    request.headers.get("authorization")?.replace(/^Bearer\s+/i, "");

  // Match either by API key (supports user-cloned sandboxes) or first matching slug
  const site = suppliedKey
    ? state.websites.find(
        (w) => w.sandboxSlug === slug && safeEqual(w.apiKey, suppliedKey)
      )
    : state.websites.find((w) => w.sandboxSlug === slug);

  if (!site) {
    return NextResponse.json(
      { error: suppliedKey ? "Unauthorized target API key" : "Sandbox target not found" },
      { status: suppliedKey ? 401 : 404 }
    );
  }

  const metrics = {
    latencyMs: site.lastLatencyMs,
    errorRatePercent: site.errorRatePercent,
    rps: site.rps,
    cpuPercent: site.cpuPercent,
    memoryPercent: site.memoryPercent,
    replicas: site.replicas,
    version: site.version,
    rateLimitEnabled: site.rateLimitEnabled,
  };

  if (site.activeFault === "500_server_error") {
    return NextResponse.json(
      {
        ok: false,
        service: site.name,
        error: "PoolExhaustedError: Database connection pool exhausted (25/25 active)",
        stackTrace:
          "at Pool.connect (src/lib/dbPool.ts:4:18)\n    at processOrder (src/app/api/checkout/route.ts:42:21)",
        metrics,
      },
      { status: 500 }
    );
  }

  if (site.activeFault === "high_traffic_spike") {
    return NextResponse.json(
      {
        ok: false,
        service: site.name,
        error: "Too Many Requests: Worker queue saturated at 2,480 req/s",
        metrics,
      },
      { status: 429 }
    );
  }

  if (site.activeFault === "memory_leak") {
    return NextResponse.json(
      {
        ok: false,
        service: site.name,
        error: "Service Unavailable: V8 heap exhaustion (96%) and major GC pause",
        metrics,
      },
      { status: 503 }
    );
  }

  if (site.activeFault === "bad_deployment") {
    return NextResponse.json(
      {
        ok: false,
        service: site.name,
        error:
          "TypeError: Cannot read properties of undefined (reading 'amountCents') in v2.4.1-canary",
        stackTrace: "at calculateTotal (src/app/api/checkout/route.ts:19:38)",
        metrics,
      },
      { status: 500 }
    );
  }

  if (site.activeFault === "dependency_timeout") {
    return NextResponse.json(
      {
        ok: false,
        service: site.name,
        error: "Gateway Timeout: Upstream provider ETIMEDOUT after 3,120ms",
        metrics,
      },
      { status: 504 }
    );
  }

  return NextResponse.json({
    ok: true,
    service: site.name,
    message: `${site.name} healthy (${site.version}, ${site.replicas} replicas)`,
    metrics,
  });
}
