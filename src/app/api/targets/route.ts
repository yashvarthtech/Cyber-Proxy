import { NextResponse } from "next/server";
import { z } from "zod";
import { getCurrentSession } from "@/lib/auth";
import {
  checkRateLimit,
  getClientIp,
  validateEmailWithMx,
  validateSafeTargetUrl,
} from "@/lib/security";
import { probeAndMaybeHealWebsite } from "@/lib/sentinel-runner";
import {
  generateApiKey,
  generateId,
  getState,
  recordAuditEvent,
  saveState,
} from "@/lib/store";
import type { MonitoredWebsite } from "@/lib/types";

const CreateTargetSchema = z.object({
  name: z.string().min(2).max(80),
  url: z.string().min(1).max(400),
  environment: z.enum(["production", "staging", "sandbox"]).default("production"),
  apiKey: z.string().max(160).optional(),
  apiKeyHeader: z.string().max(64).default("x-cyberproxy-key"),
  remediationWebhookUrl: z.string().max(400).optional().default(""),
  autoHealEnabled: z.boolean().default(true),
  requireApprovalForHighRisk: z.boolean().default(true),
  reportEmail: z.string().max(150).optional().default(""),
  reportWebhookUrl: z.string().max(400).optional().default(""),
});

export async function GET() {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const state = getState();
  return NextResponse.json({
    websites: state.websites.filter((w) => w.ownerId === session.sub),
  });
}

export async function POST(request: Request) {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rate = checkRateLimit(`add_target:${session.sub}`, 20, 5 * 60_000);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Rate limit exceeded while adding targets." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSec) } }
    );
  }

  const body = await request.json().catch(() => null);
  const parsed = CreateTargetSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid website configuration", issues: parsed.error.issues },
      { status: 400 }
    );
  }

  const data = parsed.data;
  const urlCheck = await validateSafeTargetUrl(data.url, { allowSandboxPath: true });
  if (!urlCheck.ok) {
    recordAuditEvent({
      ownerId: session.sub,
      eventType: "SSRF_BLOCKED",
      severity: "critical",
      actor: session.email,
      ipAddress: ip,
      detail: `Blocked unsafe target URL "${data.url}": ${urlCheck.reason}`,
    });
    return NextResponse.json(
      { error: `Security Policy Blocked URL: ${urlCheck.reason}` },
      { status: 400 }
    );
  }

  let normalizedRemHook = "";
  if (data.remediationWebhookUrl.trim()) {
    const hookCheck = await validateSafeTargetUrl(data.remediationWebhookUrl);
    if (!hookCheck.ok) {
      recordAuditEvent({
        ownerId: session.sub,
        eventType: "SSRF_BLOCKED",
        severity: "critical",
        actor: session.email,
        ipAddress: ip,
        detail: `Blocked remediation webhook "${data.remediationWebhookUrl}": ${hookCheck.reason}`,
      });
      return NextResponse.json(
        { error: `Remediation webhook blocked: ${hookCheck.reason}` },
        { status: 400 }
      );
    }
    normalizedRemHook = hookCheck.normalizedUrl;
  }

  let normalizedReportHook = "";
  if (data.reportWebhookUrl.trim()) {
    const rHookCheck = await validateSafeTargetUrl(data.reportWebhookUrl);
    if (!rHookCheck.ok) {
      return NextResponse.json(
        { error: `Report webhook blocked: ${rHookCheck.reason}` },
        { status: 400 }
      );
    }
    normalizedReportHook = rHookCheck.normalizedUrl;
  }

  let normalizedReportEmail = session.email;
  if (data.reportEmail.trim()) {
    const emailCheck = await validateEmailWithMx(data.reportEmail, { allowDemo: true });
    if (!emailCheck.ok) {
      return NextResponse.json({ error: emailCheck.reason }, { status: 400 });
    }
    normalizedReportEmail = emailCheck.normalized;
  }

  const state = getState();
  const isSandbox = urlCheck.normalizedUrl.startsWith("/api/sandbox/");
  const website: MonitoredWebsite = {
    id: generateId("site"),
    ownerId: session.sub,
    name: data.name.trim(),
    url: urlCheck.normalizedUrl,
    environment: data.environment,
    apiKey: data.apiKey?.trim() || generateApiKey("cp_live"),
    apiKeyHeader: data.apiKeyHeader.trim() || "x-cyberproxy-key",
    remediationWebhookUrl: normalizedRemHook,
    autoHealEnabled: data.autoHealEnabled,
    requireApprovalForHighRisk: data.requireApprovalForHighRisk,
    status: "healthy",
    activeFault: "none",
    version: "v1.0.0",
    replicas: 2,
    rateLimitEnabled: false,
    uptimePercent: 100,
    lastCheckedAt: new Date().toISOString(),
    lastStatusCode: 200,
    lastLatencyMs: 0,
    errorRatePercent: 0,
    rps: 60,
    cpuPercent: 20,
    memoryPercent: 35,
    isSandbox,
    sandboxSlug: isSandbox ? urlCheck.normalizedUrl.split("/").pop() : undefined,
    reportEmail: normalizedReportEmail,
    reportWebhookUrl: normalizedReportHook,
    dependencies: [
      { id: generateId("dep"), name: "Edge Proxy", type: "gateway", status: "healthy", latencyMs: 12 },
      { id: generateId("dep"), name: "Origin Server", type: "service", status: "healthy", latencyMs: 38 },
    ],
  };

  state.websites.push(website);
  state.logs.push({
    id: generateId("log"),
    ownerId: session.sub,
    websiteId: website.id,
    timestamp: new Date().toISOString(),
    level: "INFO",
    service: website.name,
    message: `Registered in Cyber Proxy with API key (${website.apiKey.slice(0, 12)}...)`,
  });
  saveState(state);

  recordAuditEvent({
    ownerId: session.sub,
    eventType: "TARGET_ADDED",
    severity: "info",
    actor: session.email,
    ipAddress: ip,
    detail: `Connected website "${website.name}" (${website.url})`,
  });

  const origin = new URL(request.url).origin;
  const probeResult = await probeAndMaybeHealWebsite(website.id, session.sub, origin);

  return NextResponse.json(probeResult, { status: 201 });
}

export async function DELETE(request: Request) {
  const session = await getCurrentSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { searchParams } = new URL(request.url);
  const id = searchParams.get("id");
  if (!id) {
    return NextResponse.json({ error: "Missing target id" }, { status: 400 });
  }
  const state = getState();
  const target = state.websites.find((w) => w.id === id);
  if (!target) {
    return NextResponse.json({ error: "Website not found" }, { status: 404 });
  }
  if (target.ownerId !== session.sub) {
    recordAuditEvent({
      ownerId: session.sub,
      eventType: "UNAUTHORIZED_ACCESS_BLOCKED",
      severity: "critical",
      actor: session.email,
      ipAddress: getClientIp(request),
      detail: `Blocked unauthorized DELETE attempt on website ${id}`,
    });
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  state.websites = state.websites.filter((w) => w.id !== id);
  saveState(state);
  return NextResponse.json({ ok: true });
}
