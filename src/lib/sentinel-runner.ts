import { metric } from "@vercel/functions";
import { evaluateTelemetryAnomaly, type AnomalyAssessment } from "./anomaly";
import { runAiIncidentDiagnosis } from "./ai-engine";
import { redactSecrets, validateSafeTargetUrl } from "./security";
import { generateId, getOwnerSettings, getState, recordAuditEvent, saveState } from "./store";
import type { AgentStep, Incident, IncidentReport, LogEntry, MonitoredWebsite, RemediationAction, TelemetryPoint } from "./types";

const resolveUrl = (raw: string, origin: string) => (raw.startsWith("/") ? `${origin}${raw}` : raw);

export async function performHttpProbe(website: MonitoredWebsite, baseOrigin: string) {
  const urlCheck = await validateSafeTargetUrl(website.url, { allowSandboxPath: true });
  if (!urlCheck.ok) {
    recordAuditEvent({ ownerId: website.ownerId, eventType: "SSRF_BLOCKED", severity: "critical", actor: "Sentinel Probe", ipAddress: "internal", detail: `Blocked probe "${website.url}": ${urlCheck.reason}` });
    return {
      statusCode: 0, latencyMs: 0, errorRatePercent: 100, rps: 0, cpuPercent: website.cpuPercent, memoryPercent: website.memoryPercent,
      probeMessage: `Blocked by SSRF policy: ${urlCheck.reason}`,
      ingestedLog: { id: generateId("log"), ownerId: website.ownerId, websiteId: website.id, timestamp: new Date().toISOString(), level: "FATAL" as const, service: website.name, message: `SSRF guard blocked unsafe URL: ${urlCheck.reason}` },
    };
  }

  const startedAt = performance.now();
  try {
    const headers: Record<string, string> = { Accept: "application/json, text/html, */*", "User-Agent": "CyberProxy-Sentinel/1.0" };
    if (website.apiKey) {
      headers[website.apiKeyHeader || "x-cyberproxy-key"] = website.apiKey;
      headers["Authorization"] = `Bearer ${website.apiKey}`;
    }

    const res = await fetch(resolveUrl(urlCheck.normalizedUrl, baseOrigin), { method: "GET", headers, redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(8000) });
    const elapsed = Math.round(performance.now() - startedAt);
    const ct = res.headers.get("content-type") ?? "";
    const text = (await res.text()).slice(0, 16_000);

    if (ct.includes("application/json")) {
      try {
        const d = JSON.parse(text) as Record<string, unknown>;
        const m = (d.metrics ?? d) as Record<string, unknown>;
        const latencyMs = typeof m.latencyMs === "number" ? m.latencyMs : elapsed;
        const errorRatePercent = typeof m.errorRatePercent === "number" ? m.errorRatePercent : res.status >= 500 ? 35 : res.status >= 400 ? 15 : 0.1;
        const ingestedLog: LogEntry | undefined = typeof d.error === "string" || res.status >= 400 ? {
          id: generateId("log"), ownerId: website.ownerId, websiteId: website.id, timestamp: new Date().toISOString(),
          level: res.status >= 500 ? "ERROR" : "WARN", service: website.name,
          message: redactSecrets(typeof d.error === "string" ? d.error : `HTTP ${res.status} from ${website.url}`),
          stackTrace: typeof d.stackTrace === "string" ? redactSecrets(d.stackTrace) : undefined,
        } : undefined;
        return {
          statusCode: res.status, latencyMs, errorRatePercent,
          rps: typeof m.rps === "number" ? m.rps : website.rps,
          cpuPercent: typeof m.cpuPercent === "number" ? m.cpuPercent : website.cpuPercent,
          memoryPercent: typeof m.memoryPercent === "number" ? m.memoryPercent : website.memoryPercent,
          probeMessage: typeof d.message === "string" ? redactSecrets(d.message) : `HTTP ${res.status} (${latencyMs}ms)`,
          ingestedLog,
        };
      } catch { /* fall through */ }
    }

    const bodyErr = res.status >= 500 || /Internal Server Error|ECONNREFUSED|Unhandled Runtime Error/i.test(text.slice(0, 1500));
    return {
      statusCode: res.status, latencyMs: elapsed,
      errorRatePercent: res.status >= 500 || bodyErr ? 40 : res.status >= 400 ? 15 : 0.1,
      rps: website.rps, cpuPercent: website.cpuPercent, memoryPercent: website.memoryPercent,
      probeMessage: `HTTP ${res.status} (${elapsed}ms)`,
      ingestedLog: res.status >= 400 || bodyErr ? {
        id: generateId("log"), ownerId: website.ownerId, websiteId: website.id, timestamp: new Date().toISOString(),
        level: (res.status >= 500 || bodyErr ? "ERROR" : "WARN") as "ERROR" | "WARN", service: website.name,
        message: `Probe detected HTTP ${res.status} on ${website.url}`, stackTrace: redactSecrets(text.slice(0, 400)),
      } : undefined,
    };
  } catch (err) {
    const elapsed = Math.round(performance.now() - startedAt);
    const msg = redactSecrets(err instanceof Error ? err.message : "Network error");
    return {
      statusCode: 0, latencyMs: elapsed, errorRatePercent: 100, rps: 0, cpuPercent: website.cpuPercent, memoryPercent: website.memoryPercent,
      probeMessage: `Connection failed: ${msg}`,
      ingestedLog: { id: generateId("log"), ownerId: website.ownerId, websiteId: website.id, timestamp: new Date().toISOString(), level: "FATAL" as const, service: website.name, message: `Endpoint unreachable (${msg})` },
    };
  }
}

async function executeRemediationWebhook(website: MonitoredWebsite, action: RemediationAction, baseOrigin: string): Promise<{ ok: boolean; detail: string }> {
  const hook = website.remediationWebhookUrl?.trim();
  if (!hook) return { ok: true, detail: `Generated AI runbook (${action.actionType}) for operator execution.` };

  if (hook !== "/api/sandbox/remediate") {
    const check = await validateSafeTargetUrl(hook);
    if (!check.ok) {
      recordAuditEvent({ ownerId: website.ownerId, eventType: "SSRF_BLOCKED", severity: "critical", actor: "Remediation Runner", ipAddress: "internal", detail: `Blocked remediation webhook "${hook}": ${check.reason}` });
      return { ok: false, detail: `Blocked by SSRF policy: ${check.reason}` };
    }
  }

  try {
    let payload: Record<string, unknown> = {};
    try { payload = JSON.parse(action.commandOrPayload); } catch { payload = { raw: action.commandOrPayload }; }
    const res = await fetch(resolveUrl(hook, baseOrigin), {
      method: "POST", redirect: "manual",
      headers: { "Content-Type": "application/json", [website.apiKeyHeader || "x-cyberproxy-key"]: website.apiKey, Authorization: `Bearer ${website.apiKey}` },
      body: JSON.stringify({ websiteId: website.id, sandboxSlug: website.sandboxSlug, actionType: action.actionType, payload }),
      signal: AbortSignal.timeout(8000),
    });
    const raw = await res.text();
    let msg = raw;
    try { const j = JSON.parse(raw) as { message?: string; error?: string }; msg = j.message ?? j.error ?? raw; } catch { /* raw */ }
    return res.ok ? { ok: true, detail: `HTTP ${res.status} OK: ${redactSecrets(msg)}` } : { ok: false, detail: `HTTP ${res.status}: ${redactSecrets(msg)}` };
  } catch (err) {
    return { ok: false, detail: redactSecrets(err instanceof Error ? err.message : "Webhook error") };
  }
}

function buildReportMarkdown(inc: Incident, mttrSeconds: number): string {
  const acts = inc.remediationPlan.map((a, i) => `${i + 1}. **${a.title}** (${a.riskLevel.toUpperCase()}) — ${a.executed ? a.executionResult ?? "Executed" : a.requiresApproval ? "Awaiting Approval" : "Pending"}`).join("\n");
  const fix = inc.codeFix ? `\n## AI Code Fix (\`${inc.codeFix.filePath}\`)\n\`\`\`${inc.codeFix.language}\n${inc.codeFix.fixedSnippet}\n\`\`\`\n> ${inc.codeFix.explanation}` : "";
  const ver = inc.verification ? `\n## Recovery Verification\n- HTTP: ${inc.verification.postStatusCode} | Latency: ${inc.metricsBefore.latencyMs}ms → ${inc.verification.postLatencyMs}ms\n- ${inc.verification.summary}` : "";
  return `# Cyber Proxy Report: ${inc.websiteName}\n- **Incident:** \`${inc.id}\` | **Severity:** ${inc.severity} | **MTTR:** ${mttrSeconds}s\n\n## Root Cause\n${inc.rootCause}\n\n## Actions\n${acts}${fix}${ver}`;
}

export async function dispatchIncidentReport(incident: Incident): Promise<IncidentReport> {
  const state = getState();
  const site = state.websites.find((w) => w.id === incident.websiteId && w.ownerId === incident.ownerId);
  const settings = getOwnerSettings(incident.ownerId, site?.reportEmail);
  const now = new Date().toISOString();
  const mttrSeconds = Math.max(1, Math.round(((incident.resolvedAt ? new Date(incident.resolvedAt).getTime() : Date.now()) - new Date(incident.detectedAt).getTime()) / 1000));

  const report: IncidentReport = {
    id: incident.report?.id ?? generateId("rep"),
    incidentId: incident.id, websiteId: incident.websiteId, websiteName: incident.websiteName, generatedAt: now, mttrSeconds,
    executiveSummary: incident.report?.executiveSummary ?? `Cyber Proxy diagnosed "${incident.title}" (${incident.confidenceScore}% confidence) and executed recovery.`,
    rootCause: incident.rootCause,
    impactAssessment: `Peak HTTP ${incident.metricsBefore.statusCode}, ${incident.metricsBefore.errorRatePercent.toFixed(1)}% errors, ${incident.metricsBefore.latencyMs}ms latency.`,
    actionsTaken: incident.remediationPlan.filter((a) => a.executed).map((a) => `${a.title}: ${a.executionResult ?? "Executed"}`),
    verificationSummary: incident.verification?.summary ?? "Awaiting recovery verification.",
    costAndReliabilityNote: "Automated remediation minimized downtime and prevented retry-storm waste.",
    markdownContent: "", deliveryStatus: "delivered", deliveredTo: ["Cyber Proxy Inbox"],
  };
  incident.report = report;
  report.markdownContent = buildReportMarkdown(incident, mttrSeconds);

  const deliveredTo = ["Cyber Proxy Inbox"];
  state.inbox.unshift({
    id: generateId("inb"), ownerId: incident.ownerId, reportId: report.id, incidentId: incident.id, websiteName: incident.websiteName,
    channel: "Cyber Proxy Inbox", destination: settings.reportEmail || "ops@cyberproxy.dev", sentAt: now, status: "delivered", statusCode: 200,
    preview: `${incident.severity} · ${incident.title} (${mttrSeconds}s MTTR)`, markdownContent: report.markdownContent,
  });

  const hook = site?.reportWebhookUrl?.trim() || settings.reportWebhookUrl?.trim();
  if (hook) {
    const check = await validateSafeTargetUrl(hook);
    if (!check.ok) {
      recordAuditEvent({ ownerId: incident.ownerId, eventType: "SSRF_BLOCKED", severity: "critical", actor: "Report Dispatcher", ipAddress: "internal", detail: `Blocked report webhook "${hook}": ${check.reason}` });
      state.inbox.unshift({ id: generateId("inb"), ownerId: incident.ownerId, reportId: report.id, incidentId: incident.id, websiteName: incident.websiteName, channel: "Webhook", destination: hook, sentAt: now, status: "failed", preview: `Blocked by SSRF policy: ${check.reason}`, markdownContent: report.markdownContent });
    } else {
      try {
        const body = settings.slackCompatibleFormat ? { text: `*[Cyber Proxy]* ${incident.severity} — *${incident.websiteName}* (${mttrSeconds}s MTTR)\n${incident.rootCause}`, report } : { report };
        const res = await fetch(check.normalizedUrl, { method: "POST", redirect: "manual", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(6000) });
        deliveredTo.push(`Webhook (${hook})`);
        state.inbox.unshift({ id: generateId("inb"), ownerId: incident.ownerId, reportId: report.id, incidentId: incident.id, websiteName: incident.websiteName, channel: "Webhook", destination: hook, sentAt: now, status: res.ok ? "delivered" : "failed", statusCode: res.status, preview: `Webhook POST → HTTP ${res.status}`, markdownContent: report.markdownContent });
      } catch (err) {
        state.inbox.unshift({ id: generateId("inb"), ownerId: incident.ownerId, reportId: report.id, incidentId: incident.id, websiteName: incident.websiteName, channel: "Webhook", destination: hook, sentAt: now, status: "failed", preview: err instanceof Error ? err.message : "Webhook error", markdownContent: report.markdownContent });
      }
    }
  }

  report.deliveredTo = deliveredTo;
  report.deliveryReceipt = `Delivered to ${deliveredTo.join(", ")} at ${now}`;
  metric("cyberproxy.report.dispatched", 1, { outcome: "delivered" });
  saveState(state);
  return report;
}

export async function verifyIncidentRecovery(incident: Incident, website: MonitoredWebsite, baseOrigin: string): Promise<Incident> {
  const state = getState();
  const settings = getOwnerSettings(website.ownerId, website.reportEmail);
  const probe = await performHttpProbe(website, baseOrigin);
  const now = new Date().toISOString();

  Object.assign(website, {
    lastCheckedAt: now, lastStatusCode: probe.statusCode, lastLatencyMs: probe.latencyMs,
    errorRatePercent: probe.errorRatePercent, rps: probe.rps, cpuPercent: probe.cpuPercent, memoryPercent: probe.memoryPercent,
  });

  const healthy = probe.statusCode >= 200 && probe.statusCode < 400 && probe.errorRatePercent < 5 && probe.latencyMs < 900;
  if (healthy) {
    website.status = "healthy";
    website.activeFault = "none";
    website.dependencies = website.dependencies.map((d) => ({ ...d, status: "healthy", latencyMs: Math.min(d.latencyMs, 35) }));
  }

  state.telemetry.push({ id: generateId("tel"), ownerId: website.ownerId, websiteId: website.id, timestamp: now, latencyMs: probe.latencyMs, statusCode: probe.statusCode, errorRatePercent: probe.errorRatePercent, rps: probe.rps, cpuPercent: probe.cpuPercent, memoryPercent: probe.memoryPercent, anomalyScore: healthy ? 0.3 : 5.5, isAnomaly: !healthy });

  const delta = incident.metricsBefore.latencyMs > 0 ? Math.round(((incident.metricsBefore.latencyMs - probe.latencyMs) / incident.metricsBefore.latencyMs) * 100) : 0;
  incident.verification = {
    verified: healthy, checkedAt: now, postStatusCode: probe.statusCode, postLatencyMs: probe.latencyMs, postErrorRatePercent: probe.errorRatePercent, postCpuPercent: probe.cpuPercent, postMemoryPercent: probe.memoryPercent,
    summary: healthy
      ? `Verified recovery: HTTP ${probe.statusCode}, latency ${incident.metricsBefore.latencyMs}ms → ${probe.latencyMs}ms (${delta >= 0 ? `-${delta}%` : `+${Math.abs(delta)}%`}), error rate ${probe.errorRatePercent.toFixed(1)}%.`
      : `Post-remediation probe still degraded (HTTP ${probe.statusCode}, ${probe.latencyMs}ms). Escalate fallback.`,
  };

  incident.agentTimeline.push({ id: generateId("step"), agentName: "Recovery Verifier", status: healthy ? "completed" : "failed", timestamp: now, summary: incident.verification.summary, durationMs: probe.latencyMs });
  incident.status = healthy ? "resolved" : "failed";
  if (healthy) incident.resolvedAt = now;
  saveState(state);

  if (settings.autoDispatchReports || healthy) {
    await dispatchIncidentReport(incident);
    incident.agentTimeline.push({ id: generateId("step"), agentName: "Report Dispatcher", status: "completed", timestamp: new Date().toISOString(), summary: `Report dispatched to ${incident.report?.deliveredTo.join(", ")}.`, durationMs: 45 });
    saveState(state);
  }
  return incident;
}

export async function triggerFullAutonomousPipeline(params: { website: MonitoredWebsite; anomaly: AnomalyAssessment; baseOrigin: string }): Promise<Incident> {
  const state = getState();
  const { website, anomaly, baseOrigin } = params;
  const settings = getOwnerSettings(website.ownerId, website.reportEmail);
  const recentLogs = state.logs.filter((l) => l.websiteId === website.id && l.ownerId === website.ownerId).slice(-15).reverse();

  const timeline: AgentStep[] = [
    { id: generateId("step"), agentName: "Observer Agent", status: "completed", timestamp: new Date().toISOString(), summary: `Anomaly ${anomaly.anomalyScore}/10 (${anomaly.severity}) on ${website.name}.`, evidence: anomaly.signals, durationMs: Math.round(website.lastLatencyMs) },
    { id: generateId("step"), agentName: "Log & Anomaly Triage", status: "completed", timestamp: new Date().toISOString(), summary: `Correlated ${recentLogs.length} logs & ${website.dependencies.length} nodes (${anomaly.category}).`, durationMs: 65 },
  ];

  const diag = await runAiIncidentDiagnosis({ website, anomaly, logs: recentLogs, geminiApiKey: settings.geminiApiKeyOverride });
  timeline.push({ id: generateId("step"), agentName: "Root Cause Investigator", status: "completed", timestamp: new Date().toISOString(), summary: `[${diag.aiEngine}] ${diag.rootCause} (Conf ${diag.confidenceScore}%, Eval ${diag.aiEvaluationScore}%).`, durationMs: diag.durationMs });

  const incident: Incident = {
    id: generateId("inc"), ownerId: website.ownerId, websiteId: website.id, websiteName: website.name, websiteUrl: website.url,
    title: diag.title, category: anomaly.category, severity: anomaly.severity === "Normal" ? "P3-Medium" : anomaly.severity,
    status: "investigating", detectedAt: new Date().toISOString(), anomalyScore: anomaly.anomalyScore, correlatedSignals: anomaly.signals,
    rootCause: diag.rootCause, confidenceScore: diag.confidenceScore, aiEngine: diag.aiEngine, aiEvaluationScore: diag.aiEvaluationScore,
    agentTimeline: timeline, evidenceLogs: recentLogs.slice(0, 6), codeFix: diag.codeFix, remediationPlan: diag.remediationPlan,
    metricsBefore: { statusCode: website.lastStatusCode, latencyMs: website.lastLatencyMs, errorRatePercent: website.errorRatePercent, rps: website.rps, cpuPercent: website.cpuPercent, memoryPercent: website.memoryPercent },
  };
  state.incidents.unshift(incident);
  saveState(state);

  const needsApproval = incident.remediationPlan.some((a) => a.requiresApproval);
  if (!website.autoHealEnabled) {
    incident.status = "awaiting_approval";
    incident.agentTimeline.push({ id: generateId("step"), agentName: "Safeguard Policy Gate", status: "blocked", timestamp: new Date().toISOString(), summary: "Auto-Heal disabled; awaiting operator approval.", durationMs: 5 });
    saveState(state);
    return incident;
  }

  incident.status = "remediating";
  website.status = "recovering";
  saveState(state);

  for (const act of incident.remediationPlan) {
    if (act.requiresApproval) continue;
    const res = await executeRemediationWebhook(website, act, baseOrigin);
    act.executed = res.ok;
    act.executedAt = new Date().toISOString();
    act.executionResult = res.detail;
    incident.agentTimeline.push({ id: generateId("step"), agentName: "Remediation & Patch Architect", status: res.ok ? "completed" : "failed", timestamp: act.executedAt, summary: `${act.title} → ${res.detail}`, durationMs: 140 });
  }

  if (needsApproval) {
    incident.status = "awaiting_approval";
    incident.agentTimeline.push({ id: generateId("step"), agentName: "Safeguard Policy Gate", status: "blocked", timestamp: new Date().toISOString(), summary: "High-risk operation paused for Human-in-the-Loop approval.", durationMs: 8 });
    saveState(state);
    return incident;
  }

  saveState(state);
  return verifyIncidentRecovery(incident, website, baseOrigin);
}

export async function probeAndMaybeHealWebsite(websiteId: string, ownerId: string, baseOrigin: string) {
  const state = getState();
  const website = state.websites.find((w) => w.id === websiteId && w.ownerId === ownerId);
  if (!website) throw new Error(`Website ${websiteId} not found or access denied`);

  const probe = await performHttpProbe(website, baseOrigin);
  const now = new Date().toISOString();
  Object.assign(website, {
    lastCheckedAt: now, lastStatusCode: probe.statusCode, lastLatencyMs: probe.latencyMs,
    errorRatePercent: probe.errorRatePercent, rps: probe.rps, cpuPercent: probe.cpuPercent, memoryPercent: probe.memoryPercent,
  });
  if (probe.ingestedLog) state.logs.push(probe.ingestedLog);

  const anomaly = evaluateTelemetryAnomaly(
    website,
    state.telemetry.filter((t) => t.ownerId === ownerId),
    { statusCode: probe.statusCode, latencyMs: probe.latencyMs, errorRatePercent: probe.errorRatePercent, rps: probe.rps, cpuPercent: probe.cpuPercent, memoryPercent: probe.memoryPercent },
    state.logs.filter((l) => l.ownerId === ownerId).slice(-20)
  );
  website.status = !anomaly.isAnomaly ? "healthy" : anomaly.severity === "P1-Critical" ? "critical" : "degraded";

  const telemetryPoint: TelemetryPoint = {
    id: generateId("tel"), ownerId: website.ownerId, websiteId: website.id, timestamp: now,
    latencyMs: probe.latencyMs, statusCode: probe.statusCode, errorRatePercent: probe.errorRatePercent,
    rps: probe.rps, cpuPercent: probe.cpuPercent, memoryPercent: probe.memoryPercent, anomalyScore: anomaly.anomalyScore, isAnomaly: anomaly.isAnomaly,
  };
  state.telemetry.push(telemetryPoint);
  saveState(state);
  metric("cyberproxy.probe.executed", 1, { outcome: anomaly.isAnomaly ? "anomaly" : "healthy" });

  const active = state.incidents.find((inc) => inc.websiteId === website.id && inc.ownerId === ownerId && ["investigating", "awaiting_approval", "remediating", "verifying"].includes(inc.status));
  const incident = anomaly.isAnomaly && !active ? await triggerFullAutonomousPipeline({ website, anomaly, baseOrigin }) : active;
  return { website, telemetryPoint, anomaly, incident };
}

export async function approveAndExecuteIncidentAction(incidentId: string, ownerId: string, actionId: string | undefined, approvedBy: string, baseOrigin: string): Promise<Incident> {
  const state = getState();
  const incident = state.incidents.find((i) => i.id === incidentId && i.ownerId === ownerId);
  if (!incident) throw new Error("Incident not found or access denied");
  const website = state.websites.find((w) => w.id === incident.websiteId && w.ownerId === ownerId);
  if (!website) throw new Error("Website not found");

  incident.status = "remediating";
  website.status = "recovering";
  const targets = actionId ? incident.remediationPlan.filter((a) => a.id === actionId) : incident.remediationPlan.filter((a) => !a.executed);

  for (const act of targets) {
    act.approvedBy = approvedBy;
    act.approvedAt = new Date().toISOString();
    const res = await executeRemediationWebhook(website, act, baseOrigin);
    act.executed = res.ok;
    act.executedAt = new Date().toISOString();
    act.executionResult = res.detail;
    incident.agentTimeline.push({ id: generateId("step"), agentName: "Remediation & Patch Architect", status: res.ok ? "completed" : "failed", timestamp: act.executedAt, summary: `[Approved by ${approvedBy}] ${act.title} → ${res.detail}`, durationMs: 135 });
  }

  saveState(state);
  return verifyIncidentRecovery(incident, website, baseOrigin);
}
