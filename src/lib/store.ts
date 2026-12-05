import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { hashPassword, type SessionPayload } from "./auth";
import { safeEqual } from "./security";
import type {
  FaultType,
  Incident,
  LogEntry,
  MonitoredWebsite,
  NotificationSettings,
  SecurityAuditEvent,
  SentinelState,
  TelemetryPoint,
  UserAccount,
  UserDashboardPayload,
} from "./types";

const DATA_DIR = path.join(process.cwd(), ".data");
const DATA_FILE = path.join(DATA_DIR, "sentinel-state.json");

export function generateApiKey(prefix = "cp_live"): string {
  return `${prefix}_${crypto.randomBytes(18).toString("hex")}`;
}

export function generateId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(4).toString("hex")}`;
}

function buildBaselineTelemetry(
  ownerId: string,
  websiteId: string,
  baseLatency: number,
  baseRps: number,
  baseCpu: number,
  baseMem: number
): TelemetryPoint[] {
  const now = Date.now();
  const points: TelemetryPoint[] = [];
  for (let i = 15; i >= 1; i--) {
    const j = ((i * 7) % 11) - 5;
    points.push({
      id: `tel_${websiteId}_${i}`,
      ownerId,
      websiteId,
      timestamp: new Date(now - i * 30_000).toISOString(),
      latencyMs: Math.max(18, baseLatency + j * 2),
      statusCode: 200,
      errorRatePercent: 0.1,
      rps: Math.max(10, baseRps + j * 4),
      cpuPercent: Math.max(8, Math.min(95, baseCpu + j)),
      memoryPercent: Math.max(15, Math.min(95, baseMem + Math.round(j / 2))),
      anomalyScore: 0.4,
      isAnomaly: false,
    });
  }
  return points;
}

function createStarterWebsitesForUser(ownerId: string, ownerEmail: string) {
  const now = new Date().toISOString();
  const suffix = ownerId.replace(/[^a-z0-9]/gi, "").slice(-6) || "usr";
  const siteId = `site_starter_${suffix}`;
  const site: MonitoredWebsite = {
    id: siteId,
    ownerId,
    name: "Starter Sandbox API",
    url: "/api/sandbox/nexuspay",
    environment: "sandbox",
    apiKey: generateApiKey("cp_live"),
    apiKeyHeader: "x-cyberproxy-key",
    remediationWebhookUrl: "/api/sandbox/remediate",
    autoHealEnabled: true,
    requireApprovalForHighRisk: true,
    status: "healthy",
    activeFault: "none",
    version: "v2.4.0",
    replicas: 2,
    rateLimitEnabled: false,
    uptimePercent: 99.95,
    lastCheckedAt: now,
    lastStatusCode: 200,
    lastLatencyMs: 42,
    errorRatePercent: 0.1,
    rps: 130,
    cpuPercent: 24,
    memoryPercent: 40,
    isSandbox: true,
    sandboxSlug: "nexuspay",
    reportEmail: ownerEmail,
    dependencies: [
      { id: generateId("dep"), name: "Edge Proxy", type: "gateway", status: "healthy", latencyMs: 10 },
      { id: generateId("dep"), name: "Primary DB", type: "database", status: "healthy", latencyMs: 18 },
      { id: generateId("dep"), name: "Redis Cache", type: "cache", status: "healthy", latencyMs: 4 },
    ],
  };
  return {
    websites: [site],
    telemetry: buildBaselineTelemetry(ownerId, siteId, 42, 130, 24, 40),
    logs: [
      {
        id: generateId("log"),
        ownerId,
        websiteId: siteId,
        timestamp: now,
        level: "INFO" as const,
        service: site.name,
        message: "Workspace initialized with isolated API key and zero-trust sandbox probe.",
      },
    ],
  };
}

function createInitialState(): SentinelState {
  const now = new Date().toISOString();
  const users: UserAccount[] = [
    {
      id: "user_alex",
      email: "alex@cyberproxy.dev",
      name: "Alex Mercer",
      role: "admin",
      passwordHash: hashPassword("Sentinel#2026!"),
      createdAt: now,
    },
    {
      id: "user_sarah",
      email: "sarah@acme-ops.io",
      name: "Sarah Chen",
      role: "operator",
      passwordHash: hashPassword("AcmeGuard#2026!"),
      createdAt: now,
    },
  ];

  const makeSite = (
    p: Partial<MonitoredWebsite> & Pick<MonitoredWebsite, "id" | "ownerId" | "name" | "url" | "apiKey" | "sandboxSlug" | "dependencies">
  ): MonitoredWebsite => ({
    environment: "sandbox",
    apiKeyHeader: "x-cyberproxy-key",
    remediationWebhookUrl: "/api/sandbox/remediate",
    autoHealEnabled: true,
    requireApprovalForHighRisk: true,
    status: "healthy",
    activeFault: "none",
    version: "v2.4.0",
    replicas: 2,
    rateLimitEnabled: false,
    uptimePercent: 99.95,
    lastCheckedAt: now,
    lastStatusCode: 200,
    lastLatencyMs: 46,
    errorRatePercent: 0.1,
    rps: 145,
    cpuPercent: 28,
    memoryPercent: 44,
    isSandbox: true,
    ...p,
  });

  const websites: MonitoredWebsite[] = [
    makeSite({
      id: "site_nexuspay",
      ownerId: "user_alex",
      name: "NexusPay Checkout API",
      url: "/api/sandbox/nexuspay",
      apiKey: "cp_live_nexuspay_9f3a81c4e2b07d11",
      sandboxSlug: "nexuspay",
      reportEmail: "alex@cyberproxy.dev",
      dependencies: [
        { id: "dep_gw", name: "Edge API Gateway", type: "gateway", status: "healthy", latencyMs: 11 },
        { id: "dep_pg", name: "Postgres Primary", type: "database", status: "healthy", latencyMs: 18 },
        { id: "dep_rd", name: "Redis Session Store", type: "cache", status: "healthy", latencyMs: 4 },
        { id: "dep_st", name: "Stripe Settlement", type: "external_api", status: "healthy", latencyMs: 32 },
      ],
    }),
    makeSite({
      id: "site_vortex",
      ownerId: "user_alex",
      name: "Vortex AI Storefront",
      url: "/api/sandbox/vortex",
      apiKey: "cp_live_vortex_4b8d19e7a1c30f55",
      sandboxSlug: "vortex",
      version: "v3.1.2",
      replicas: 3,
      lastLatencyMs: 62,
      errorRatePercent: 0.2,
      rps: 310,
      cpuPercent: 34,
      memoryPercent: 51,
      reportEmail: "alex@cyberproxy.dev",
      dependencies: [
        { id: "dep_cdn", name: "Global CDN Edge", type: "gateway", status: "healthy", latencyMs: 9 },
        { id: "dep_inv", name: "Inventory Microservice", type: "service", status: "healthy", latencyMs: 24 },
        { id: "dep_cat", name: "Catalog Search Cache", type: "cache", status: "healthy", latencyMs: 6 },
      ],
    }),
    makeSite({
      id: "site_pulseauth",
      ownerId: "user_alex",
      name: "PulseAuth Identity Proxy",
      url: "/api/sandbox/pulseauth",
      apiKey: "cp_live_pulseauth_7d2e54a9c0f82b19",
      sandboxSlug: "pulseauth",
      version: "v1.9.4",
      rateLimitEnabled: true,
      lastLatencyMs: 31,
      errorRatePercent: 0.0,
      rps: 215,
      cpuPercent: 21,
      memoryPercent: 38,
      reportEmail: "alex@cyberproxy.dev",
      dependencies: [
        { id: "dep_waf", name: "Edge WAF Shield", type: "gateway", status: "healthy", latencyMs: 7 },
        { id: "dep_kv", name: "JWKS Token Vault", type: "database", status: "healthy", latencyMs: 14 },
      ],
    }),
    makeSite({
      id: "site_acme_edge",
      ownerId: "user_sarah",
      name: "Acme Payments Edge",
      url: "/api/sandbox/acme-edge",
      apiKey: "cp_live_acme_3e91c48b7a20d612",
      sandboxSlug: "acme-edge",
      version: "v4.0.1",
      replicas: 3,
      rateLimitEnabled: true,
      lastLatencyMs: 39,
      rps: 190,
      cpuPercent: 25,
      memoryPercent: 41,
      reportEmail: "sarah@acme-ops.io",
      dependencies: [
        { id: "dep_ac_gw", name: "Acme Cloudflare Edge", type: "gateway", status: "healthy", latencyMs: 8 },
        { id: "dep_ac_db", name: "Ledger Cluster", type: "database", status: "healthy", latencyMs: 21 },
      ],
    }),
  ];

  const telemetry: TelemetryPoint[] = [
    ...buildBaselineTelemetry("user_alex", "site_nexuspay", 46, 145, 28, 44),
    ...buildBaselineTelemetry("user_alex", "site_vortex", 62, 310, 34, 51),
    ...buildBaselineTelemetry("user_alex", "site_pulseauth", 31, 215, 21, 38),
    ...buildBaselineTelemetry("user_sarah", "site_acme_edge", 39, 190, 25, 41),
  ];

  const logs: LogEntry[] = [
    { id: "log_seed_1", ownerId: "user_alex", websiteId: "site_nexuspay", timestamp: now, level: "INFO", service: "checkout-api", message: "Health check passed: Postgres pool 4/25 connections active, Redis RTT 3.8ms" },
    { id: "log_seed_2", ownerId: "user_alex", websiteId: "site_vortex", timestamp: now, level: "INFO", service: "vortex-web", message: "Edge cache hit ratio 94.2%, SSR p95 latency 61ms" },
    { id: "log_seed_3", ownerId: "user_alex", websiteId: "site_pulseauth", timestamp: now, level: "INFO", service: "pulseauth-core", message: "JWKS key rotation verified, token validation queue 0ms" },
    { id: "log_seed_4", ownerId: "user_sarah", websiteId: "site_acme_edge", timestamp: now, level: "INFO", service: "acme-edge", message: "Tenant-isolated health check passed (TLS 1.3 + mTLS verified)." },
  ];

  const resolvedAt = new Date(Date.now() - 36 * 60_000).toISOString();
  const historicalIncident: Incident = {
    id: "inc_hist_001",
    ownerId: "user_alex",
    websiteId: "site_vortex",
    websiteName: "Vortex AI Storefront",
    websiteUrl: "/api/sandbox/vortex",
    title: "Flash-Sale Traffic Spike & Cache Stampede Mitigated",
    category: "high_traffic",
    severity: "P2-High",
    status: "resolved",
    detectedAt: new Date(Date.now() - 36 * 60_000 - 18_000).toISOString(),
    resolvedAt,
    anomalyScore: 7.4,
    correlatedSignals: ["Traffic burst: 1,940 req/s (6.2x baseline)", "Latency anomaly: 1,140ms"],
    rootCause: "Unthrottled bot traffic burst on /api/catalog triggered a Redis cache stampede.",
    confidenceScore: 94,
    aiEngine: "gemini-4-hydrogen",
    aiEvaluationScore: 96,
    metricsBefore: { statusCode: 429, latencyMs: 1140, errorRatePercent: 14.2, rps: 1940, cpuPercent: 89, memoryPercent: 72 },
    evidenceLogs: [{ id: "log_hist_1", ownerId: "user_alex", websiteId: "site_vortex", timestamp: resolvedAt, level: "ERROR", service: "vortex-web", message: "Cache miss storm on /api/catalog" }],
    agentTimeline: [
      { id: "step_h1", agentName: "Observer Agent", status: "completed", timestamp: resolvedAt, summary: "Detected 6.2x RPS surge and 1,140ms latency spike.", durationMs: 120 },
      { id: "step_h2", agentName: "Root Cause Investigator", status: "completed", timestamp: resolvedAt, summary: "Identified unthrottled bot burst causing cache stampede.", durationMs: 920 },
      { id: "step_h3", agentName: "Remediation & Patch Architect", status: "completed", timestamp: resolvedAt, summary: "Enabled adaptive rate limiter & scaled replicas 2 -> 3.", durationMs: 640 },
      { id: "step_h4", agentName: "Recovery Verifier", status: "completed", timestamp: resolvedAt, summary: "Verified HTTP 200 OK, latency dropped to 58ms.", durationMs: 180 },
    ],
    remediationPlan: [
      { id: "act_h1", actionType: "enable_rate_limiter", title: "Enable Adaptive Edge Rate Limiter", description: "Throttle bursty IP ranges above 120 req/min.", riskLevel: "low", requiresApproval: false, executed: true, executedAt: resolvedAt, executionResult: "HTTP 200 OK: Rate limiter enabled.", rollbackPlan: "Disable rate-limiter flag.", commandOrPayload: "{\"action\":\"enable_rate_limiter\",\"limitRpm\":120}" },
    ],
    verification: { verified: true, checkedAt: resolvedAt, postStatusCode: 200, postLatencyMs: 58, postErrorRatePercent: 0.1, postCpuPercent: 34, postMemoryPercent: 51, summary: "Service recovered in 18s (1140ms -> 58ms)." },
    report: {
      id: "rep_hist_001",
      incidentId: "inc_hist_001",
      websiteId: "site_vortex",
      websiteName: "Vortex AI Storefront",
      generatedAt: resolvedAt,
      mttrSeconds: 18,
      executiveSummary: "Cyber Proxy autonomously mitigated a 6.2x traffic burst on Vortex AI Storefront in 18s.",
      rootCause: "Unthrottled bot traffic burst triggered a Redis cache stampede.",
      impactAssessment: "Peak 14.2% HTTP 429 for 18s; zero data loss.",
      actionsTaken: ["Enabled sliding-window rate limiter", "Autoscaled replicas 2 -> 3"],
      verificationSummary: "Verified HTTP 200 OK at 58ms latency.",
      costAndReliabilityNote: "Edge throttling prevents unnecessary compute scaling cost.",
      markdownContent: "# Cyber Proxy Report: Vortex AI Storefront\n\n- **MTTR:** 18s\n- **Root Cause:** Unthrottled traffic burst\n- **Verification:** HTTP 200 OK (58ms)",
      deliveryStatus: "delivered",
      deliveredTo: ["Cyber Proxy Inbox"],
      deliveryReceipt: `Delivered at ${resolvedAt}`,
    },
  };

  return {
    users,
    websites,
    telemetry,
    logs,
    incidents: [historicalIncident],
    inbox: [
      {
        id: "inb_hist_1",
        ownerId: "user_alex",
        reportId: "rep_hist_001",
        incidentId: "inc_hist_001",
        websiteName: "Vortex AI Storefront",
        channel: "Cyber Proxy Inbox",
        destination: "alex@cyberproxy.dev",
        sentAt: resolvedAt,
        status: "delivered",
        statusCode: 200,
        preview: "Autonomous recovery verified in 18s: 1140ms -> 58ms.",
        markdownContent: historicalIncident.report!.markdownContent,
      },
    ],
    auditEvents: [
      { id: "aud_1", ownerId: "user_alex", timestamp: now, eventType: "ACCOUNT_CREATED", severity: "info", actor: "alex@cyberproxy.dev", ipAddress: "127.0.0.1", detail: "Zero-trust multi-tenant workspace initialized." },
      { id: "aud_2", ownerId: "user_sarah", timestamp: now, eventType: "ACCOUNT_CREATED", severity: "info", actor: "sarah@acme-ops.io", ipAddress: "127.0.0.1", detail: "Tenant-isolated workspace initialized for Acme Ops." },
    ],
    settingsByOwner: {
      user_alex: { reportWebhookUrl: "", reportEmail: "alex@cyberproxy.dev", autoDispatchReports: true, slackCompatibleFormat: true },
      user_sarah: { reportWebhookUrl: "", reportEmail: "sarah@acme-ops.io", autoDispatchReports: true, slackCompatibleFormat: true },
    },
    lastUpdatedAt: now,
  };
}

declare global {
  var __cyberProxyStoreV2: SentinelState | undefined;
}

function loadFromDisk(): SentinelState | null {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8")) as SentinelState;
      if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.websites)) return parsed;
    }
  } catch { /* serverless read-only fallback */ }
  return null;
}

export function saveState(state: SentinelState): void {
  state.lastUpdatedAt = new Date().toISOString();
  if (state.telemetry.length > 400) state.telemetry = state.telemetry.slice(-400);
  if (state.logs.length > 350) state.logs = state.logs.slice(-350);
  if (state.incidents.length > 80) state.incidents = state.incidents.slice(0, 80);
  if (state.inbox.length > 80) state.inbox = state.inbox.slice(0, 80);
  if (state.auditEvents.length > 120) state.auditEvents = state.auditEvents.slice(0, 120);
  globalThis.__cyberProxyStoreV2 = state;
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(DATA_FILE, JSON.stringify(state, null, 2), "utf8");
  } catch { /* read-only fs */ }
}

export function getState(): SentinelState {
  if (!globalThis.__cyberProxyStoreV2) {
    globalThis.__cyberProxyStoreV2 = loadFromDisk() ?? createInitialState();
  }
  return globalThis.__cyberProxyStoreV2;
}

export function resetDemoForUser(ownerId: string, email: string): void {
  const fresh = createInitialState();
  const cur = getState();
  const isSeeded = fresh.users.some((u) => u.id === ownerId);
  if (isSeeded) {
    cur.websites = [...cur.websites.filter((w) => w.ownerId !== ownerId), ...fresh.websites.filter((w) => w.ownerId === ownerId)];
    cur.telemetry = [...cur.telemetry.filter((t) => t.ownerId !== ownerId), ...fresh.telemetry.filter((t) => t.ownerId === ownerId)];
    cur.logs = [...cur.logs.filter((l) => l.ownerId !== ownerId), ...fresh.logs.filter((l) => l.ownerId === ownerId)];
    cur.incidents = [...cur.incidents.filter((i) => i.ownerId !== ownerId), ...fresh.incidents.filter((i) => i.ownerId === ownerId)];
    cur.inbox = [...cur.inbox.filter((b) => b.ownerId !== ownerId), ...fresh.inbox.filter((b) => b.ownerId === ownerId)];
    cur.settingsByOwner[ownerId] = fresh.settingsByOwner[ownerId];
  } else {
    const starter = createStarterWebsitesForUser(ownerId, email);
    cur.websites = [...cur.websites.filter((w) => w.ownerId !== ownerId), ...starter.websites];
    cur.telemetry = [...cur.telemetry.filter((t) => t.ownerId !== ownerId), ...starter.telemetry];
    cur.logs = [...cur.logs.filter((l) => l.ownerId !== ownerId), ...starter.logs];
    cur.incidents = cur.incidents.filter((i) => i.ownerId !== ownerId);
    cur.inbox = cur.inbox.filter((b) => b.ownerId !== ownerId);
  }
  saveState(cur);
}

export function ensureUserWorkspace(session: SessionPayload): UserAccount {
  const state = getState();
  let user = state.users.find((u) => u.id === session.sub);
  if (!user) {
    user = {
      id: session.sub,
      email: session.email,
      name: session.name,
      role: session.role,
      passwordHash: hashPassword(crypto.randomBytes(16).toString("hex")),
      createdAt: new Date().toISOString(),
    };
    state.users.push(user);
  }
  if (!state.settingsByOwner[user.id]) {
    state.settingsByOwner[user.id] = { reportWebhookUrl: "", reportEmail: user.email, autoDispatchReports: true, slackCompatibleFormat: true };
  }
  if (!state.websites.some((w) => w.ownerId === user.id)) {
    const starter = createStarterWebsitesForUser(user.id, user.email);
    state.websites.push(...starter.websites);
    state.telemetry.push(...starter.telemetry);
    state.logs.push(...starter.logs);
  }
  saveState(state);
  return user;
}

export function getOwnerSettings(ownerId: string, fallbackEmail = ""): NotificationSettings {
  const state = getState();
  if (!state.settingsByOwner[ownerId]) {
    state.settingsByOwner[ownerId] = { reportWebhookUrl: "", reportEmail: fallbackEmail, autoDispatchReports: true, slackCompatibleFormat: true };
    saveState(state);
  }
  return state.settingsByOwner[ownerId];
}

export function recordAuditEvent(event: Omit<SecurityAuditEvent, "id" | "timestamp">): void {
  const state = getState();
  state.auditEvents.unshift({ id: generateId("aud"), timestamp: new Date().toISOString(), ...event });
  saveState(state);
}

export function getUserScopedDashboard(session: SessionPayload): UserDashboardPayload {
  const user = ensureUserWorkspace(session);
  const state = getState();
  const settings = getOwnerSettings(user.id, user.email);
  return {
    user: { id: user.id, email: user.email, name: user.name, role: user.role },
    websites: state.websites.filter((w) => w.ownerId === user.id),
    telemetry: state.telemetry.filter((t) => t.ownerId === user.id),
    logs: state.logs.filter((l) => l.ownerId === user.id),
    incidents: state.incidents.filter((i) => i.ownerId === user.id),
    inbox: state.inbox.filter((b) => b.ownerId === user.id),
    auditEvents: state.auditEvents.filter((a) => a.ownerId === user.id),
    settings: {
      reportWebhookUrl: settings.reportWebhookUrl,
      reportEmail: settings.reportEmail,
      autoDispatchReports: settings.autoDispatchReports,
      slackCompatibleFormat: settings.slackCompatibleFormat,
      hasCustomGeminiKey: Boolean(settings.geminiApiKeyOverride),
    },
    geminiServerConfigured: Boolean(settings.geminiApiKeyOverride || process.env.GEMINI_API_KEY),
    lastUpdatedAt: state.lastUpdatedAt,
  };
}

export function findWebsiteByApiKey(apiKey: string): MonitoredWebsite | undefined {
  return getState().websites.find((w) => safeEqual(w.apiKey, apiKey));
}

export function setSandboxFault(websiteId: string, ownerId: string, fault: FaultType): MonitoredWebsite | null {
  const state = getState();
  const site = state.websites.find((w) => w.id === websiteId && w.ownerId === ownerId);
  if (!site) return null;
  site.activeFault = fault;

  const presets: Record<FaultType, Partial<MonitoredWebsite>> = {
    none: { status: "healthy", lastStatusCode: 200, errorRatePercent: 0.1, cpuPercent: 26, memoryPercent: 43, lastLatencyMs: 45, rps: 150 },
    "500_server_error": { status: "critical", lastStatusCode: 500, errorRatePercent: 42.8, cpuPercent: 78, memoryPercent: 82, lastLatencyMs: 1480 },
    high_traffic_spike: { status: "critical", lastStatusCode: 429, errorRatePercent: 28.5, rps: 2480, cpuPercent: 94, memoryPercent: 76, lastLatencyMs: 2310 },
    memory_leak: { status: "degraded", lastStatusCode: 503, errorRatePercent: 18.4, cpuPercent: 72, memoryPercent: 96, lastLatencyMs: 1890 },
    bad_deployment: { status: "critical", version: "v2.4.1-canary", lastStatusCode: 500, errorRatePercent: 54.0, cpuPercent: 52, memoryPercent: 61, lastLatencyMs: 620 },
    dependency_timeout: { status: "critical", lastStatusCode: 504, errorRatePercent: 35.2, cpuPercent: 41, memoryPercent: 58, lastLatencyMs: 3120 },
  };
  Object.assign(site, presets[fault]);
  site.dependencies = site.dependencies.map((d, idx) => ({
    ...d,
    status: fault === "none" ? "healthy" : idx === 1 ? "critical" : "degraded",
    latencyMs: fault === "none" ? Math.min(d.latencyMs, 28) : d.latencyMs * 3,
  }));

  saveState(state);
  return site;
}
