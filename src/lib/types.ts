export type ServiceStatus = "healthy" | "degraded" | "critical" | "recovering";

export type FaultType =
  | "none"
  | "500_server_error"
  | "high_traffic_spike"
  | "memory_leak"
  | "bad_deployment"
  | "dependency_timeout";

export type RiskLevel = "low" | "medium" | "high";

export type IncidentStatus =
  | "investigating"
  | "awaiting_approval"
  | "remediating"
  | "verifying"
  | "resolved"
  | "failed";

export type ActionType =
  | "restart_worker"
  | "enable_rate_limiter"
  | "scale_replicas"
  | "clear_cache_and_pool"
  | "apply_hotfix_patch"
  | "rollback_deployment";

export interface UserAccount {
  id: string;
  email: string;
  name: string;
  role: "admin" | "operator";
  passwordHash: string;
  createdAt: string;
}

export interface PublicUser {
  id: string;
  email: string;
  name: string;
  role: "admin" | "operator";
}

export interface SecurityAuditEvent {
  id: string;
  ownerId: string;
  timestamp: string;
  eventType:
    | "LOGIN_SUCCESS"
    | "LOGIN_FAILED"
    | "ACCOUNT_CREATED"
    | "LOGOUT"
    | "API_KEY_ROTATED"
    | "SSRF_BLOCKED"
    | "RATE_LIMIT_EXCEEDED"
    | "UNAUTHORIZED_ACCESS_BLOCKED"
    | "HITL_APPROVAL"
    | "TARGET_ADDED";
  severity: "info" | "warn" | "critical";
  actor: string;
  ipAddress: string;
  detail: string;
}

export interface ServiceDependency {
  id: string;
  name: string;
  type: "gateway" | "service" | "database" | "cache" | "external_api";
  status: ServiceStatus;
  latencyMs: number;
}

export interface MonitoredWebsite {
  id: string;
  ownerId: string;
  name: string;
  url: string;
  environment: "production" | "staging" | "sandbox";
  apiKey: string;
  apiKeyHeader: string;
  remediationWebhookUrl: string;
  autoHealEnabled: boolean;
  requireApprovalForHighRisk: boolean;
  status: ServiceStatus;
  activeFault: FaultType;
  version: string;
  replicas: number;
  rateLimitEnabled: boolean;
  uptimePercent: number;
  lastCheckedAt: string;
  lastStatusCode: number;
  lastLatencyMs: number;
  errorRatePercent: number;
  rps: number;
  cpuPercent: number;
  memoryPercent: number;
  dependencies: ServiceDependency[];
  isSandbox: boolean;
  sandboxSlug?: string;
  reportEmail?: string;
  reportWebhookUrl?: string;
}

export interface TelemetryPoint {
  id: string;
  ownerId: string;
  websiteId: string;
  timestamp: string;
  latencyMs: number;
  statusCode: number;
  errorRatePercent: number;
  rps: number;
  cpuPercent: number;
  memoryPercent: number;
  anomalyScore: number;
  isAnomaly: boolean;
}

export interface LogEntry {
  id: string;
  ownerId: string;
  websiteId: string;
  timestamp: string;
  level: "INFO" | "WARN" | "ERROR" | "FATAL";
  service: string;
  message: string;
  stackTrace?: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface AgentStep {
  id: string;
  agentName:
    | "Observer Agent"
    | "Log & Anomaly Triage"
    | "Root Cause Investigator"
    | "Remediation & Patch Architect"
    | "Safeguard Policy Gate"
    | "Recovery Verifier"
    | "Report Dispatcher";
  status: "completed" | "running" | "blocked" | "failed";
  timestamp: string;
  summary: string;
  evidence?: string[];
  durationMs: number;
}

export interface CodeFixPatch {
  filePath: string;
  language: string;
  issueSummary: string;
  buggySnippet: string;
  fixedSnippet: string;
  explanation: string;
}

export interface RemediationAction {
  id: string;
  actionType: ActionType;
  title: string;
  description: string;
  riskLevel: RiskLevel;
  requiresApproval: boolean;
  approvedBy?: string;
  approvedAt?: string;
  executed: boolean;
  executedAt?: string;
  executionResult?: string;
  rollbackPlan: string;
  commandOrPayload: string;
}

export interface VerificationResult {
  verified: boolean;
  checkedAt: string;
  postStatusCode: number;
  postLatencyMs: number;
  postErrorRatePercent: number;
  postCpuPercent: number;
  postMemoryPercent: number;
  summary: string;
  fallbackSuggestion?: string;
}

export interface IncidentReport {
  id: string;
  incidentId: string;
  websiteId: string;
  websiteName: string;
  generatedAt: string;
  mttrSeconds: number;
  executiveSummary: string;
  rootCause: string;
  impactAssessment: string;
  actionsTaken: string[];
  verificationSummary: string;
  costAndReliabilityNote: string;
  markdownContent: string;
  deliveryStatus: "delivered" | "queued" | "failed";
  deliveredTo: string[];
  deliveryReceipt?: string;
}

export interface Incident {
  id: string;
  ownerId: string;
  websiteId: string;
  websiteName: string;
  websiteUrl: string;
  title: string;
  category:
    | "server_error"
    | "high_traffic"
    | "memory_leak"
    | "bad_deployment"
    | "dependency_failure"
    | "availability_drop";
  severity: "P1-Critical" | "P2-High" | "P3-Medium";
  status: IncidentStatus;
  detectedAt: string;
  resolvedAt?: string;
  anomalyScore: number;
  correlatedSignals: string[];
  rootCause: string;
  confidenceScore: number;
  aiEngine: "gemini-4-hydrogen" | "heuristic-fallback";
  aiEvaluationScore: number;
  agentTimeline: AgentStep[];
  evidenceLogs: LogEntry[];
  codeFix?: CodeFixPatch;
  remediationPlan: RemediationAction[];
  verification?: VerificationResult;
  report?: IncidentReport;
  metricsBefore: {
    statusCode: number;
    latencyMs: number;
    errorRatePercent: number;
    rps: number;
    cpuPercent: number;
    memoryPercent: number;
  };
}

export interface NotificationSettings {
  reportWebhookUrl: string;
  reportEmail: string;
  autoDispatchReports: boolean;
  slackCompatibleFormat: boolean;
  geminiApiKeyOverride?: string;
}

export interface DeliveryInboxItem {
  id: string;
  ownerId: string;
  reportId: string;
  incidentId: string;
  websiteName: string;
  channel: "Cyber Proxy Inbox" | "Webhook" | "Email Simulation";
  destination: string;
  sentAt: string;
  status: "delivered" | "failed";
  statusCode?: number;
  preview: string;
  markdownContent: string;
}

export interface SentinelState {
  users: UserAccount[];
  websites: MonitoredWebsite[];
  telemetry: TelemetryPoint[];
  logs: LogEntry[];
  incidents: Incident[];
  inbox: DeliveryInboxItem[];
  auditEvents: SecurityAuditEvent[];
  settingsByOwner: Record<string, NotificationSettings>;
  lastUpdatedAt: string;
}

export interface UserDashboardPayload {
  user: PublicUser;
  websites: MonitoredWebsite[];
  telemetry: TelemetryPoint[];
  logs: LogEntry[];
  incidents: Incident[];
  inbox: DeliveryInboxItem[];
  auditEvents: SecurityAuditEvent[];
  settings: Omit<NotificationSettings, "geminiApiKeyOverride"> & {
    hasCustomGeminiKey: boolean;
  };
  geminiServerConfigured: boolean;
  lastUpdatedAt: string;
}
