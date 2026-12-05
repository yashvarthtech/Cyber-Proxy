import { NextResponse } from "next/server";
import { getCurrentSession } from "@/lib/auth";
import { getClientIp } from "@/lib/security";
import { generateApiKey, getState, recordAuditEvent, saveState } from "@/lib/store";

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await context.params;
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
      detail: `Blocked cross-tenant API key rotation attempt on ${id}`,
    });
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  site.apiKey = generateApiKey("cp_live");
  saveState(state);

  recordAuditEvent({
    ownerId: session.sub,
    eventType: "API_KEY_ROTATED",
    severity: "info",
    actor: session.email,
    ipAddress: getClientIp(request),
    detail: `Rotated API key for "${site.name}" (${site.apiKey.slice(0, 12)}...)`,
  });

  return NextResponse.json({ ok: true, apiKey: site.apiKey });
}
