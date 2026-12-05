import { NextResponse } from "next/server";
import { getCurrentSession } from "@/lib/auth";
import { getClientIp } from "@/lib/security";
import { dispatchIncidentReport } from "@/lib/sentinel-runner";
import { getState, recordAuditEvent } from "@/lib/store";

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
  const incident = state.incidents.find((i) => i.id === id);

  if (!incident) {
    return NextResponse.json({ error: "Incident not found" }, { status: 404 });
  }

  if (incident.ownerId !== session.sub) {
    recordAuditEvent({
      ownerId: session.sub,
      eventType: "UNAUTHORIZED_ACCESS_BLOCKED",
      severity: "critical",
      actor: session.email,
      ipAddress: getClientIp(request),
      detail: `Blocked cross-tenant report dispatch attempt on ${id}`,
    });
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const report = await dispatchIncidentReport(incident);
  return NextResponse.json({ ok: true, report });
}
