import { NextResponse } from "next/server";
import {
  buildSessionCookieHeaderOptions,
  getCurrentSession,
} from "@/lib/auth";
import { getClientIp } from "@/lib/security";
import { recordAuditEvent } from "@/lib/store";

export async function POST(request: Request) {
  const session = await getCurrentSession();
  if (session) {
    recordAuditEvent({
      ownerId: session.sub,
      eventType: "LOGOUT",
      severity: "info",
      actor: session.email,
      ipAddress: getClientIp(request),
      detail: "User signed out and session cookie revoked.",
    });
  }

  const response = NextResponse.json({ ok: true });
  response.cookies.set({
    ...buildSessionCookieHeaderOptions(request, 0),
    value: "",
  });
  return response;
}
