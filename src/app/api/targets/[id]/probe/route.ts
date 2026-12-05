import { NextResponse } from "next/server";
import { metric } from "@vercel/functions";
import { getCurrentSession } from "@/lib/auth";
import { checkRateLimit, getClientIp } from "@/lib/security";
import { probeAndMaybeHealWebsite } from "@/lib/sentinel-runner";
import { getState, recordAuditEvent, saveState } from "@/lib/store";

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const rate = checkRateLimit(`probe:${session.sub}`, 40, 60_000);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Probe rate limit exceeded." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSec) } }
    );
  }

  const { id } = await context.params;
  const origin = new URL(request.url).origin;

  try {
    const result = await probeAndMaybeHealWebsite(id, session.sub, origin);
    metric("cyberproxy.api.probe", 1, { outcome: "success" });
    return NextResponse.json(result);
  } catch (err) {
    metric("cyberproxy.api.probe", 1, { outcome: "error" });
    const message = err instanceof Error ? err.message : "Probe failed";
    return NextResponse.json({ error: message }, { status: 404 });
  }
}

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await context.params;
  const body = (await request.json().catch(() => ({}))) as {
    autoHealEnabled?: boolean;
    requireApprovalForHighRisk?: boolean;
  };
  const state = getState();
  const site = state.websites.find((w) => w.id === id);
  if (!site) {
    return NextResponse.json({ error: "Website not found" }, { status: 404 });
  }
  if (site.ownerId !== session.sub) {
    recordAuditEvent({
      ownerId: session.sub,
      eventType: "UNAUTHORIZED_ACCESS_BLOCKED",
      severity: "critical",
      actor: session.email,
      ipAddress: getClientIp(request),
      detail: `Blocked cross-tenant PATCH on target ${id}`,
    });
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  if (typeof body.autoHealEnabled === "boolean") {
    site.autoHealEnabled = body.autoHealEnabled;
  }
  if (typeof body.requireApprovalForHighRisk === "boolean") {
    site.requireApprovalForHighRisk = body.requireApprovalForHighRisk;
  }
  saveState(state);
  return NextResponse.json({ website: site });
}
