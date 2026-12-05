import { NextResponse } from "next/server";
import { z } from "zod";
import { getCurrentSession } from "@/lib/auth";
import { getClientIp, validateEmailWithMx, validateSafeTargetUrl } from "@/lib/security";
import {
  getOwnerSettings,
  getUserScopedDashboard,
  recordAuditEvent,
  resetDemoForUser,
  saveState,
  getState,
} from "@/lib/store";

export async function GET() {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  return NextResponse.json(getUserScopedDashboard(session));
}

const SettingsPatchSchema = z.object({
  action: z.enum(["update_settings", "reset_demo"]).optional(),
  reportWebhookUrl: z.string().max(500).optional(),
  reportEmail: z.string().max(150).optional(),
  autoDispatchReports: z.boolean().optional(),
  slackCompatibleFormat: z.boolean().optional(),
  geminiApiKeyOverride: z.string().max(200).optional(),
});

export async function POST(request: Request) {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const body = await request.json().catch(() => ({}));
  const parsed = SettingsPatchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid request payload", issues: parsed.error.issues },
      { status: 400 }
    );
  }

  if (parsed.data.action === "reset_demo") {
    resetDemoForUser(session.sub, session.email);
    return NextResponse.json(getUserScopedDashboard(session));
  }

  const settings = getOwnerSettings(session.sub, session.email);

  if (parsed.data.reportWebhookUrl !== undefined) {
    const trimmedHook = parsed.data.reportWebhookUrl.trim();
    if (trimmedHook) {
      const check = await validateSafeTargetUrl(trimmedHook);
      if (!check.ok) {
        recordAuditEvent({
          ownerId: session.sub,
          eventType: "SSRF_BLOCKED",
          severity: "critical",
          actor: session.email,
          ipAddress: getClientIp(request),
          detail: `Blocked unsafe report webhook URL "${trimmedHook}": ${check.reason}`,
        });
        return NextResponse.json(
          { error: `Report webhook blocked by security policy: ${check.reason}` },
          { status: 400 }
        );
      }
      settings.reportWebhookUrl = check.normalizedUrl;
    } else {
      settings.reportWebhookUrl = "";
    }
  }

  if (parsed.data.reportEmail !== undefined) {
    const trimmedEmail = parsed.data.reportEmail.trim();
    if (trimmedEmail) {
      const emailCheck = await validateEmailWithMx(trimmedEmail, { allowDemo: true });
      if (!emailCheck.ok) {
        return NextResponse.json({ error: emailCheck.reason }, { status: 400 });
      }
      settings.reportEmail = emailCheck.normalized;
    } else {
      settings.reportEmail = "";
    }
  }
  if (parsed.data.autoDispatchReports !== undefined) {
    settings.autoDispatchReports = parsed.data.autoDispatchReports;
  }
  if (parsed.data.slackCompatibleFormat !== undefined) {
    settings.slackCompatibleFormat = parsed.data.slackCompatibleFormat;
  }
  if (parsed.data.geminiApiKeyOverride !== undefined) {
    settings.geminiApiKeyOverride = parsed.data.geminiApiKeyOverride.trim();
  }

  saveState(getState());
  return NextResponse.json({
    ok: true,
    dashboard: getUserScopedDashboard(session),
  });
}
