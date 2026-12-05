import { NextResponse } from "next/server";
import { z } from "zod";
import { getCurrentSession } from "@/lib/auth";
import { getClientIp } from "@/lib/security";
import {
  approveAndExecuteIncidentAction,
  dispatchIncidentReport,
} from "@/lib/sentinel-runner";
import { generateId, getState, recordAuditEvent, saveState } from "@/lib/store";

const DecisionSchema = z.object({
  decision: z.enum(["approve", "reject"]),
  actionId: z.string().optional(),
});

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await context.params;
  const body = await request.json().catch(() => null);
  const parsed = DecisionSchema.safeParse(body);

  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid approval payload", issues: parsed.error.issues },
      { status: 400 }
    );
  }

  const state = getState();
  const targetIncident = state.incidents.find((i) => i.id === id);
  if (!targetIncident) {
    return NextResponse.json({ error: "Incident not found" }, { status: 404 });
  }
  if (targetIncident.ownerId !== session.sub) {
    recordAuditEvent({
      ownerId: session.sub,
      eventType: "UNAUTHORIZED_ACCESS_BLOCKED",
      severity: "critical",
      actor: session.email,
      ipAddress: getClientIp(request),
      detail: `Blocked cross-tenant approval attempt on incident ${id}`,
    });
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const origin = new URL(request.url).origin;
  const operatorName = `${session.name} (${session.email})`;

  recordAuditEvent({
    ownerId: session.sub,
    eventType: "HITL_APPROVAL",
    severity: parsed.data.decision === "approve" ? "info" : "warn",
    actor: session.email,
    ipAddress: getClientIp(request),
    detail: `Operator ${parsed.data.decision.toUpperCase()}D high-risk action on incident ${id}`,
  });

  if (parsed.data.decision === "reject") {
    targetIncident.status = "failed";
    targetIncident.agentTimeline.push({
      id: generateId("step"),
      agentName: "Safeguard Policy Gate",
      status: "failed",
      timestamp: new Date().toISOString(),
      summary: `Remediation rejected by ${operatorName}. Escalated for manual engineering triage.`,
      durationMs: 5,
    });
    saveState(state);
    await dispatchIncidentReport(targetIncident);
    return NextResponse.json({ incident: targetIncident });
  }

  try {
    const incident = await approveAndExecuteIncidentAction(
      id,
      session.sub,
      parsed.data.actionId,
      operatorName,
      origin
    );
    return NextResponse.json({ incident });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Approval failed" },
      { status: 404 }
    );
  }
}
