"use client";

import React, { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { useRouter } from "next/navigation";
import {
  Activity, AlertTriangle, ArrowRight, Bot, CheckCircle2, Code2, Copy, Cpu, Database,
  Eye, EyeOff, FileText, Flame, Globe, HardDrive, Inbox, KeyRound, Layers, Lock, LogOut,
  Play, Plus, RefreshCw, RotateCcw, Send, ServerCrash, Shield, ShieldAlert, ShieldCheck,
  Sparkles, Terminal, Trash2, User, Zap,
} from "lucide-react";
import type { FaultType, Incident, MonitoredWebsite, ServiceStatus, UserDashboardPayload } from "@/lib/types";
import { validateEmailSyntax } from "@/lib/email-validation";
import { TelemetryCharts } from "./TelemetryCharts";
import { AddTargetModal } from "./AddTargetModal";
import { IncidentReportModal } from "./IncidentReportModal";

type ActiveTab = "command" | "incidents" | "reports" | "security" | "integration";
const CARD = "rounded-2xl border border-slate-800/80 bg-[#0b1120]/85";
const INP = "w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none";
const SIM_BTN = "px-3 py-1.5 rounded-lg border text-xs inline-flex items-center gap-1.5 disabled:opacity-50";
const STATUS_BADGE: Record<ServiceStatus, string> = {
  healthy: "bg-emerald-500/12 text-emerald-300 border-emerald-500/30",
  degraded: "bg-amber-500/12 text-amber-300 border-amber-500/30",
  critical: "bg-rose-500/12 text-rose-300 border-rose-500/40",
  recovering: "bg-cyan-500/12 text-cyan-300 border-cyan-500/40",
};
const STATUS_DOT: Record<ServiceStatus, string> = {
  healthy: "bg-emerald-400",
  degraded: "bg-amber-400 animate-pulse",
  critical: "bg-rose-500 animate-ping",
  recovering: "bg-cyan-400 animate-pulse",
};

export function CyberProxyDashboard({ initialData }: { initialData: UserDashboardPayload }) {
  const router = useRouter();
  const [data, setData] = useState(initialData);
  const [selectedSiteId, setSelectedSiteId] = useState(initialData.websites[0]?.id ?? "");
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(initialData.incidents[0]?.id ?? null);
  const [activeTab, setActiveTab] = useState<ActiveTab>("command");
  const [autoMonitor, setAutoMonitor] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ type: "info" | "success" | "warn"; text: string } | null>(null);
  const [showAddModal, setShowAddModal] = useState(false);
  const [reportModalIncidentId, setReportModalIncidentId] = useState<string | null>(null);
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});
  const [logFilter, setLogFilter] = useState<"ALL" | "ERROR" | "WARN" | "INFO">("ALL");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [webhookInput, setWebhookInput] = useState(initialData.settings.reportWebhookUrl);
  const [emailInput, setEmailInput] = useState(initialData.settings.reportEmail);
  const [autoDispatchInput, setAutoDispatchInput] = useState(initialData.settings.autoDispatchReports);
  const [slackFormatInput, setSlackFormatInput] = useState(initialData.settings.slackCompatibleFormat);
  const [geminiKeyInput, setGeminiKeyInput] = useState("");

  const originHost = useSyncExternalStore(() => () => {}, () => window.location.origin, () => "https://cyber-proxy-sentinel.vercel.app");

  const fetchState = useCallback(async () => {
    const res = await fetch("/api/state", { cache: "no-store" });
    if (res.status === 401) { router.push("/login"); return; }
    if (!res.ok) return;
    const next = (await res.json()) as UserDashboardPayload;
    setData(next);
    setSelectedIncidentId((prev) => prev ?? next.incidents[0]?.id ?? null);
  }, [router]);

  const selectedSite = useMemo(() => data.websites.find((w) => w.id === selectedSiteId) ?? data.websites[0], [data.websites, selectedSiteId]);
  const selectedIncident = useMemo(() => data.incidents.find((i) => i.id === selectedIncidentId) ?? data.incidents[0], [data.incidents, selectedIncidentId]);
  const reportModalIncident = useMemo(() => (reportModalIncidentId ? data.incidents.find((i) => i.id === reportModalIncidentId) ?? null : null), [data.incidents, reportModalIncidentId]);

  const probeWebsite = useCallback(async (siteId: string) => {
    setBusyAction(`probe_${siteId}`);
    try {
      const res = await fetch(`/api/targets/${siteId}/probe`, { method: "POST" });
      const json = (await res.json()) as { incident?: Incident; error?: string };
      if (!res.ok) throw new Error(json.error ?? "Probe failed");
      await fetchState();
      if (json.incident) {
        setSelectedIncidentId(json.incident.id);
        setBanner({ type: json.incident.status === "resolved" ? "success" : "warn", text: json.incident.status === "resolved" ? `Auto-Healed: ${json.incident.title} — verified HTTP 200 & report delivered!` : `Incident ${json.incident.id} (${json.incident.status.replace("_", " ")}): ${json.incident.title}` });
      } else {
        setBanner({ type: "info", text: "Probe completed: Target healthy and within baseline." });
      }
    } catch (err) {
      setBanner({ type: "warn", text: err instanceof Error ? err.message : "Probe error" });
    } finally { setBusyAction(null); }
  }, [fetchState]);

  useEffect(() => {
    if (!autoMonitor || !selectedSite) return;
    const t = setInterval(() => void probeWebsite(selectedSite.id), 10000);
    return () => clearInterval(t);
  }, [autoMonitor, selectedSite, probeWebsite]);

  async function injectFault(siteId: string, fault: FaultType) {
    setBusyAction(`fault_${fault}`);
    setBanner({ type: "info", text: `Injecting "${fault.replace(/_/g, " ")}" → Probing → Running AI Diagnosis & Self-Healing...` });
    try {
      const res = await fetch(`/api/targets/${siteId}/fault`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ fault, autoScan: true }) });
      const json = (await res.json()) as { incident?: Incident; error?: string };
      if (!res.ok) throw new Error(json.error ?? "Fault injection failed");
      await fetchState();
      if (json.incident) {
        setSelectedIncidentId(json.incident.id);
        if (json.incident.status === "awaiting_approval") { setActiveTab("incidents"); setBanner({ type: "warn", text: `Safeguard Policy Gate paused "${json.incident.title}" for Human Approval!` }); }
        else if (json.incident.status === "resolved") setBanner({ type: "success", text: `Self-Healing Complete! "${json.incident.title}" healed (${json.incident.aiEngine}), verified HTTP 200 & report dispatched.` });
      }
    } catch (err) {
      setBanner({ type: "warn", text: err instanceof Error ? err.message : "Fault injection failed" });
    } finally { setBusyAction(null); }
  }

  async function simulateExternalTelemetry(site: MonitoredWebsite) {
    setBusyAction(`ext_${site.id}`);
    try {
      const res = await fetch("/api/v1/telemetry", {
        method: "POST", headers: { "Content-Type": "application/json", "x-cyberproxy-key": site.apiKey },
        body: JSON.stringify({ statusCode: 502, latencyMs: 1840, errorRatePercent: 32.5, rps: 940, cpuPercent: 86, memoryPercent: 88, logs: [{ level: "ERROR", service: site.name, message: "Bad Gateway 502: Upstream worker timeout", stackTrace: "at UpstreamProxy.forward (proxy.ts:88)" }] }),
      });
      const json = (await res.json()) as { incidentId?: string; error?: string };
      if (!res.ok) throw new Error(json.error ?? "Telemetry push failed");
      await fetchState();
      if (json.incidentId) { setSelectedIncidentId(json.incidentId); setActiveTab("incidents"); }
      setBanner({ type: "success", text: `Ingested error telemetry via API key for ${site.name}.` });
    } catch (err) {
      setBanner({ type: "warn", text: err instanceof Error ? err.message : "Telemetry failed" });
    } finally { setBusyAction(null); }
  }

  async function handleRotateKey(site: MonitoredWebsite) {
    setBusyAction(`rot_${site.id}`);
    try {
      const res = await fetch(`/api/targets/${site.id}/rotate-key`, { method: "POST" });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) throw new Error(json.error ?? "Key rotation failed");
      await fetchState();
      setRevealedKeys((p) => ({ ...p, [site.id]: true }));
      setBanner({ type: "success", text: `Rotated API key for "${site.name}" and logged to Audit Trail.` });
    } catch (err) {
      setBanner({ type: "warn", text: err instanceof Error ? err.message : "Rotation failed" });
    } finally { setBusyAction(null); }
  }

  async function handleApproval(incidentId: string, decision: "approve" | "reject") {
    setBusyAction(`dec_${incidentId}`);
    try {
      const res = await fetch(`/api/incidents/${incidentId}/approve`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ decision }) });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) throw new Error(json.error ?? "Decision failed");
      await fetchState();
      setBanner({ type: decision === "approve" ? "success" : "warn", text: decision === "approve" ? "Approved & executed! Recovery verified and report dispatched." : "Action rejected and escalated." });
    } catch (err) {
      setBanner({ type: "warn", text: err instanceof Error ? err.message : "Approval failed" });
    } finally { setBusyAction(null); }
  }

  async function handleSaveSettings(e: React.FormEvent) {
    e.preventDefault();
    if (emailInput.trim()) {
      const check = validateEmailSyntax(emailInput, { allowDemo: true });
      if (!check.ok) {
        setBanner({ type: "warn", text: check.reason });
        return;
      }
    }
    setBusyAction("save");
    try {
      const res = await fetch("/api/state", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "update_settings", reportWebhookUrl: webhookInput, reportEmail: emailInput, autoDispatchReports: autoDispatchInput, slackCompatibleFormat: slackFormatInput, geminiApiKeyOverride: geminiKeyInput || undefined }),
      });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) { setBanner({ type: "warn", text: json.error ?? "Failed to save" }); await fetchState(); return; }
      setGeminiKeyInput("");
      await fetchState();
      setBanner({ type: "success", text: "Delivery & Gemini AI settings saved securely." });
    } finally { setBusyAction(null); }
  }

  const copyText = (id: string, val: string) => { void navigator.clipboard.writeText(val); setCopiedId(id); setTimeout(() => setCopiedId(null), 1500); };
  const healthyCount = data.websites.filter((w) => w.status === "healthy").length;
  const openIncidents = data.incidents.filter((i) => i.status !== "resolved" && i.status !== "failed");
  const awaitingApprovalCount = data.incidents.filter((i) => i.status === "awaiting_approval").length;
  const siteTelemetry = selectedSite ? data.telemetry.filter((t) => t.websiteId === selectedSite.id) : [];
  const siteLogs = selectedSite ? data.logs.filter((l) => l.websiteId === selectedSite.id).filter((l) => logFilter === "ALL" || l.level === logFilter).slice().reverse() : [];

  return (
    <div className="min-h-screen flex flex-col">
      <header className="sticky top-0 z-40 border-b border-slate-800/75 bg-[#050811]/90 backdrop-blur-md">
        <div className="max-w-[1400px] mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="relative flex items-center justify-center w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-500/20 to-emerald-500/15 border border-cyan-500/40">
              <Shield className="w-4 h-4 text-cyan-400" />
              <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-emerald-400 ring-2 ring-[#050811]" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">Cyber Proxy</h1>
                <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-emerald-500/12 text-emerald-300 border border-emerald-500/25">Zero-Trust</span>
              </div>
              <p className="text-[11px] text-slate-400">AI Website Monitor & Self-Healing Proxy</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button onClick={() => setAutoMonitor((v) => !v)} className={`px-3 py-1.5 rounded-lg border text-xs font-medium inline-flex items-center gap-1.5 transition ${autoMonitor ? "border-emerald-500/40 bg-emerald-500/12 text-emerald-300" : "border-slate-800 bg-slate-900/80 text-slate-300 hover:bg-slate-800"}`}>
              <Activity className={`w-3.5 h-3.5 ${autoMonitor ? "animate-pulse" : ""}`} />
              {autoMonitor ? "Auto-Probe: ON" : "Auto-Probe"}
            </button>
            <button onClick={() => setShowAddModal(true)} className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs inline-flex items-center gap-1.5 transition">
              <Plus className="w-3.5 h-3.5" /> Connect Website
            </button>
            <div className="flex items-center gap-2 pl-2 border-l border-slate-800">
              <div className="hidden sm:flex items-center gap-2 px-2.5 py-1 rounded-lg bg-slate-900/80 border border-slate-800">
                <User className="w-3.5 h-3.5 text-cyan-400" />
                <div className="leading-tight"><p className="text-[11px] font-medium text-white">{data.user.name}</p><p className="text-[10px] font-mono text-slate-400">{data.user.email}</p></div>
              </div>
              <button onClick={async () => { setBusyAction("reset"); await fetch("/api/state", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "reset_demo" }) }); await fetchState(); setBanner({ type: "info", text: "Workspace reset to clean baseline." }); setBusyAction(null); }} disabled={busyAction !== null} title="Reset Workspace" className="p-2 rounded-lg border border-slate-800 bg-slate-900/80 hover:bg-slate-800 text-slate-400 hover:text-white transition"><RotateCcw className="w-3.5 h-3.5" /></button>
              <button onClick={async () => { await fetch("/api/auth/logout", { method: "POST" }); router.push("/login"); router.refresh(); }} title="Sign Out" className="px-2.5 py-1.5 rounded-lg border border-slate-800 bg-slate-900/80 hover:bg-rose-500/15 hover:border-rose-500/30 text-xs text-slate-300 hover:text-rose-200 inline-flex items-center gap-1.5 transition"><LogOut className="w-3.5 h-3.5" /><span className="hidden md:inline">Sign Out</span></button>
            </div>
          </div>
        </div>

        <div className="max-w-[1400px] mx-auto px-4 sm:px-6 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/60">
          <nav className="flex flex-wrap items-center gap-1 py-1.5">
            {([
              { id: "command", label: "Overview", icon: Activity },
              { id: "incidents", label: "AI Incidents", icon: Bot, badge: openIncidents.length },
              { id: "reports", label: "Reports", icon: Inbox, badge: data.inbox.length },
              { id: "security", label: "Security & Audit", icon: Lock, badge: data.auditEvents.filter((a) => a.severity === "critical").length },
              { id: "integration", label: "API Key SDK", icon: Code2 },
            ] as const).map((tab) => {
              const Icon = tab.icon;
              const active = activeTab === tab.id;
              return (
                <button key={tab.id} onClick={() => setActiveTab(tab.id)} className={`px-3 py-1.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition ${active ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30" : "text-slate-400 hover:text-slate-200 hover:bg-slate-900/60 border border-transparent"}`}>
                  <Icon className="w-3.5 h-3.5" />{tab.label}
                  {"badge" in tab && tab.badge !== undefined && tab.badge > 0 && (
                    <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono ${tab.id === "incidents" && awaitingApprovalCount > 0 ? "bg-amber-500 text-slate-950 font-bold" : "bg-slate-800 text-slate-200"}`}>{tab.badge}</span>
                  )}
                </button>
              );
            })}
          </nav>
          <div className="hidden lg:flex items-center gap-4 text-[11px] font-mono text-slate-400 py-1.5">
            <span>Health: <strong className="text-emerald-400">{healthyCount}/{data.websites.length}</strong></span>
            <span>AI: <strong className={data.geminiServerConfigured ? "text-cyan-400" : "text-amber-300"}>{data.geminiServerConfigured ? "Gemini 4 Hydrogen" : "Fallback"}</strong></span>
            {awaitingApprovalCount > 0 && <button onClick={() => setActiveTab("incidents")} className="text-amber-300 bg-amber-500/15 border border-amber-500/30 px-2 py-0.5 rounded-full animate-pulse">{awaitingApprovalCount} Approval Required</button>}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-[1400px] w-full mx-auto px-4 sm:px-6 py-6 space-y-5">
        {banner && (
          <div className={`rounded-xl border px-4 py-3 text-xs flex items-center justify-between gap-3 ${banner.type === "success" ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200" : banner.type === "warn" ? "border-amber-500/40 bg-amber-500/10 text-amber-200" : "border-cyan-500/40 bg-cyan-500/10 text-cyan-200"}`}>
            <div className="flex items-center gap-2">
              {banner.type === "success" ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : banner.type === "warn" ? <AlertTriangle className="w-4 h-4 shrink-0" /> : <Sparkles className="w-4 h-4 shrink-0" />}
              <span>{banner.text}</span>
            </div>
            <button onClick={() => setBanner(null)} className="text-[11px] opacity-75 hover:opacity-100">Dismiss</button>
          </div>
        )}

        {activeTab === "command" && (
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
            <section className="xl:col-span-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Your Monitored Websites ({data.websites.length})</h2>
                <button onClick={() => setShowAddModal(true)} className="text-xs text-cyan-400 hover:text-cyan-300 font-medium">+ Add Website</button>
              </div>
              {data.websites.map((site) => {
                const isSel = selectedSite?.id === site.id;
                const shown = revealedKeys[site.id];
                return (
                  <div key={site.id} onClick={() => setSelectedSiteId(site.id)} className={`cursor-pointer rounded-2xl border p-4 transition ${isSel ? "border-cyan-500/60 bg-[#0d1629] shadow-lg shadow-cyan-950/25" : "border-slate-800/80 bg-[#0b1120]/75 hover:border-slate-700"}`}>
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2"><span className={`w-2.5 h-2.5 rounded-full shrink-0 ${STATUS_DOT[site.status]}`} /><h3 className="text-sm font-semibold text-white truncate">{site.name}</h3></div>
                        <p className="text-[11px] font-mono text-slate-400 truncate mt-0.5">{site.url}</p>
                      </div>
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-mono uppercase border shrink-0 ${STATUS_BADGE[site.status]}`}>{site.status}</span>
                    </div>
                    <div className="grid grid-cols-4 gap-2 mt-3 pt-3 border-t border-slate-800/70 text-[11px] font-mono">
                      <div><span className="text-slate-500 block text-[10px]">HTTP</span><span className={site.lastStatusCode >= 400 || site.lastStatusCode === 0 ? "text-rose-400 font-semibold" : "text-emerald-400"}>{site.lastStatusCode || "ERR"}</span></div>
                      <div><span className="text-slate-500 block text-[10px]">LATENCY</span><span className="text-slate-200">{site.lastLatencyMs}ms</span></div>
                      <div><span className="text-slate-500 block text-[10px]">RPS</span><span className="text-slate-200">{Math.round(site.rps)}</span></div>
                      <div><span className="text-slate-500 block text-[10px]">ERR %</span><span className={site.errorRatePercent >= 5 ? "text-rose-400" : "text-slate-200"}>{site.errorRatePercent.toFixed(1)}%</span></div>
                    </div>
                    <div className="mt-3 flex items-center justify-between gap-2 rounded-lg bg-slate-950/75 border border-slate-800/80 px-2.5 py-1.5" onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center gap-1.5 min-w-0"><KeyRound className="w-3 h-3 text-cyan-400 shrink-0" /><span className="font-mono text-[10px] text-slate-300 truncate">{shown ? site.apiKey : `${site.apiKey.slice(0, 12)}••••••••••••`}</span></div>
                      <div className="flex items-center gap-1 shrink-0">
                        <button onClick={() => setRevealedKeys((p) => ({ ...p, [site.id]: !p[site.id] }))} className="p-1 text-slate-400 hover:text-white" title="Reveal">{shown ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}</button>
                        <button onClick={() => copyText(site.id, site.apiKey)} className="p-1 text-slate-400 hover:text-cyan-300" title="Copy">{copiedId === site.id ? <CheckCircle2 className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}</button>
                        <button onClick={() => void handleRotateKey(site)} disabled={busyAction !== null} className="p-1 text-slate-400 hover:text-amber-300" title="Rotate API Key"><RefreshCw className="w-3 h-3" /></button>
                        {!site.isSandbox && <button onClick={async () => { await fetch(`/api/targets?id=${encodeURIComponent(site.id)}`, { method: "DELETE" }); await fetchState(); }} className="p-1 text-slate-500 hover:text-rose-400" title="Remove"><Trash2 className="w-3 h-3" /></button>}
                      </div>
                    </div>
                    <div className="mt-2.5 flex items-center justify-between text-[11px]" onClick={(e) => e.stopPropagation()}>
                      <button onClick={async () => { await fetch(`/api/targets/${site.id}/probe`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ autoHealEnabled: !site.autoHealEnabled }) }); await fetchState(); }} className={`inline-flex items-center gap-1 font-medium ${site.autoHealEnabled ? "text-emerald-400" : "text-slate-500"}`}><ShieldCheck className="w-3.5 h-3.5" /> Auto-Heal: {site.autoHealEnabled ? "ON" : "OFF"}</button>
                      <button onClick={() => void probeWebsite(site.id)} disabled={busyAction !== null} className="text-cyan-400 hover:text-cyan-300 font-medium inline-flex items-center gap-1"><Play className="w-3 h-3" /> Probe Now</button>
                    </div>
                  </div>
                );
              })}
            </section>

            {selectedSite && (
              <section className="xl:col-span-8 space-y-5">
                <div className={`${CARD} p-5 space-y-4`}>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2.5">
                        <h2 className="text-lg font-bold text-white">{selectedSite.name}</h2>
                        <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-slate-800 text-slate-300">{selectedSite.version} · {selectedSite.replicas} replicas</span>
                        {selectedSite.rateLimitEnabled && <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">Rate-Limiter Active</span>}
                      </div>
                      <p className="text-xs font-mono text-slate-400 mt-0.5">{selectedSite.url} · Header: {selectedSite.apiKeyHeader}</p>
                    </div>
                    <div className="flex items-center gap-4 font-mono text-xs">
                      <span className="flex items-center gap-1.5 text-slate-300"><Cpu className="w-4 h-4 text-cyan-400" /> CPU <strong className={selectedSite.cpuPercent > 80 ? "text-rose-400" : "text-white"}>{Math.round(selectedSite.cpuPercent)}%</strong></span>
                      <span className="flex items-center gap-1.5 text-slate-300"><HardDrive className="w-4 h-4 text-amber-400" /> RAM <strong className={selectedSite.memoryPercent > 85 ? "text-rose-400" : "text-white"}>{Math.round(selectedSite.memoryPercent)}%</strong></span>
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5">
                    <div className="flex items-center justify-between gap-2 mb-2.5">
                      <p className="text-xs font-semibold text-amber-300 flex items-center gap-1.5"><Zap className="w-4 h-4" />{selectedSite.isSandbox ? "Self-Healing Simulator (Trigger Failure → AI Diagnose, Fix, Verify & Report)" : "External Telemetry Simulator (/api/v1/telemetry)"}</p>
                      {busyAction && <span className="text-[11px] font-mono text-cyan-300 animate-pulse">AI Agent Pipeline Running...</span>}
                    </div>
                    {selectedSite.isSandbox ? (
                      <div className="flex flex-wrap gap-2">
                        <button disabled={busyAction !== null} onClick={() => void injectFault(selectedSite.id, "500_server_error")} className={`${SIM_BTN} border-rose-500/35 bg-rose-500/12 hover:bg-rose-500/20 text-rose-200`}><ServerCrash className="w-3.5 h-3.5" />500 DB Pool Crash (Auto-Heal)</button>
                        <button disabled={busyAction !== null} onClick={() => void injectFault(selectedSite.id, "high_traffic_spike")} className={`${SIM_BTN} border-amber-500/35 bg-amber-500/12 hover:bg-amber-500/20 text-amber-200`}><Flame className="w-3.5 h-3.5" />High Traffic 12x Spike</button>
                        <button disabled={busyAction !== null} onClick={() => void injectFault(selectedSite.id, "memory_leak")} className={`${SIM_BTN} border-purple-500/35 bg-purple-500/12 hover:bg-purple-500/20 text-purple-200`}><HardDrive className="w-3.5 h-3.5" />96% Memory Leak</button>
                        <button disabled={busyAction !== null} onClick={() => void injectFault(selectedSite.id, "bad_deployment")} className={`${SIM_BTN} border-cyan-500/35 bg-cyan-500/12 hover:bg-cyan-500/20 text-cyan-200`}><ShieldAlert className="w-3.5 h-3.5" />Bad Deploy v2.4.1 (Approval Gate)</button>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center gap-2">
                        <button disabled={busyAction !== null} onClick={() => void simulateExternalTelemetry(selectedSite)} className={`${SIM_BTN} border-rose-500/35 bg-rose-500/12 hover:bg-rose-500/20 text-rose-200`}><Send className="w-3.5 h-3.5" />Simulate 502 Error via API Key</button>
                        <button onClick={() => setActiveTab("integration")} className={`${SIM_BTN} border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200`}>View Integration Snippet</button>
                      </div>
                    )}
                  </div>
                </div>

                <TelemetryCharts points={siteTelemetry} websiteName={selectedSite.name} />

                <div className={`${CARD} p-4`}>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5 mb-3"><Layers className="w-4 h-4 text-cyan-400" />Service Dependency Map</h3>
                  <div className="flex flex-wrap items-center gap-3">
                    <div className="px-3.5 py-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 text-xs"><span className="text-[10px] uppercase font-mono text-cyan-300 block">Cyber Proxy</span><strong className="text-white">Sentinel Probe</strong></div>
                    <ArrowRight className="w-4 h-4 text-slate-600 hidden sm:block" />
                    {selectedSite.dependencies.map((dep, idx) => (
                      <React.Fragment key={dep.id}>
                        <div className={`px-3.5 py-2 rounded-xl border text-xs min-w-[140px] ${STATUS_BADGE[dep.status]}`}>
                          <div className="flex items-center justify-between gap-2"><span className="text-[10px] uppercase font-mono opacity-80">{dep.type}</span><span className="font-mono text-[10px]">{dep.latencyMs}ms</span></div>
                          <div className="font-semibold text-white mt-0.5 flex items-center gap-1.5"><Database className="w-3 h-3 opacity-80" />{dep.name}</div>
                        </div>
                        {idx < selectedSite.dependencies.length - 1 && <ArrowRight className="w-3.5 h-3.5 text-slate-700 hidden md:block" />}
                      </React.Fragment>
                    ))}
                  </div>
                </div>

                <div className={`${CARD} p-4 space-y-3`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5"><Terminal className="w-4 h-4 text-emerald-400" />Operational Log Stream</h3>
                    <div className="flex items-center gap-1">
                      {(["ALL", "ERROR", "WARN", "INFO"] as const).map((lvl) => (
                        <button key={lvl} onClick={() => setLogFilter(lvl)} className={`px-2 py-1 rounded text-[10px] font-mono ${logFilter === lvl ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "text-slate-400 hover:bg-slate-800"}`}>{lvl}</button>
                      ))}
                    </div>
                  </div>
                  <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
                    {siteLogs.length === 0 ? <p className="text-xs text-slate-500 py-4 text-center">No logs matching filter.</p> : siteLogs.map((log) => (
                      <div key={log.id} className="rounded-lg border border-slate-800/80 bg-slate-950/70 p-2.5 font-mono text-[11px]">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${log.level === "FATAL" || log.level === "ERROR" ? "bg-rose-500/20 text-rose-300" : log.level === "WARN" ? "bg-amber-500/20 text-amber-300" : "bg-emerald-500/15 text-emerald-300"}`}>{log.level}</span>
                            <span className="text-slate-300 truncate">{log.message}</span>
                          </div>
                          <span suppressHydrationWarning className="text-slate-500 text-[10px] shrink-0">{new Date(log.timestamp).toLocaleTimeString()}</span>
                        </div>
                        {log.stackTrace && <pre className="mt-1.5 text-[10px] text-rose-300/80 whitespace-pre-wrap pl-2 border-l border-rose-500/30">{log.stackTrace}</pre>}
                      </div>
                    ))}
                  </div>
                </div>
              </section>
            )}
          </div>
        )}

        {activeTab === "incidents" && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <aside className="lg:col-span-4 space-y-2.5">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Incidents ({data.incidents.length})</h2>
              {data.incidents.map((inc) => (
                <button key={inc.id} onClick={() => setSelectedIncidentId(inc.id)} className={`w-full text-left rounded-xl border p-3.5 transition ${selectedIncident?.id === inc.id ? "border-cyan-500/60 bg-[#0d1629]" : "border-slate-800 bg-[#0b1120]/80 hover:border-slate-700"}`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className={`px-2 py-0.5 rounded-full text-[10px] font-mono ${inc.severity === "P1-Critical" ? "bg-rose-500/20 text-rose-300" : "bg-amber-500/20 text-amber-300"}`}>{inc.severity}</span>
                    <span className={`text-[10px] font-mono uppercase ${inc.status === "resolved" ? "text-emerald-400" : inc.status === "awaiting_approval" ? "text-amber-300" : "text-cyan-400"}`}>{inc.status.replace("_", " ")}</span>
                  </div>
                  <h3 className="text-sm font-semibold text-white mt-1.5 line-clamp-2">{inc.title}</h3>
                  <p className="text-[11px] text-slate-400 mt-1 flex items-center justify-between"><span>{inc.websiteName}</span><span className="font-mono">{inc.aiEngine}</span></p>
                </button>
              ))}
            </aside>
            {selectedIncident ? (
              <section className="lg:col-span-8 space-y-4">
                {selectedIncident.status === "awaiting_approval" && (
                  <div className="rounded-2xl border border-amber-500/50 bg-amber-500/10 p-5 space-y-3">
                    <div className="flex items-start gap-3"><ShieldAlert className="w-6 h-6 text-amber-400 shrink-0 mt-0.5" /><div><h3 className="text-sm font-bold text-amber-200">Human-in-the-Loop Safeguard Approval Required</h3><p className="text-xs text-amber-100/80 mt-1">High-risk production mutations require explicit operator authorization before execution.</p></div></div>
                    <div className="flex flex-wrap gap-2 pl-9">
                      <button disabled={busyAction !== null} onClick={() => void handleApproval(selectedIncident.id, "approve")} className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs inline-flex items-center gap-1.5"><ShieldCheck className="w-4 h-4" />Approve & Execute Recovery + Verify</button>
                      <button disabled={busyAction !== null} onClick={() => void handleApproval(selectedIncident.id, "reject")} className="px-4 py-2 rounded-lg border border-rose-500/40 bg-rose-500/15 hover:bg-rose-500/25 text-rose-200 font-medium text-xs">Reject & Escalate</button>
                    </div>
                  </div>
                )}
                <div className={`${CARD} p-5 space-y-4`}>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2"><span className="font-mono text-xs text-cyan-400">{selectedIncident.id}</span><span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-slate-800 text-slate-200">AI: {selectedIncident.aiEngine}</span><span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-emerald-500/15 text-emerald-300">Confidence {selectedIncident.confidenceScore}% · Eval {selectedIncident.aiEvaluationScore}%</span></div>
                      <h2 className="text-lg font-bold text-white mt-1">{selectedIncident.title}</h2>
                    </div>
                    <button onClick={() => setReportModalIncidentId(selectedIncident.id)} className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs inline-flex items-center gap-1.5"><FileText className="w-3.5 h-3.5" />Open & Send Final Report</button>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-rose-400">AI Root Cause Explanation</h3>
                    <p className="text-sm text-slate-200 leading-relaxed">{selectedIncident.rootCause}</p>
                    <div className="pt-2 flex flex-wrap gap-2">{selectedIncident.correlatedSignals.map((sig, idx) => <span key={idx} className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-[11px] text-slate-300">{sig}</span>)}</div>
                  </div>
                  <div className="space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">Multi-Agent Autonomous Timeline</h3>
                    {selectedIncident.agentTimeline.map((step) => (
                      <div key={step.id} className="flex items-start gap-3 rounded-xl border border-slate-800/80 bg-slate-900/50 p-3 text-xs">
                        <span className={`mt-1 w-2.5 h-2.5 rounded-full shrink-0 ${step.status === "completed" ? "bg-emerald-400" : step.status === "blocked" ? "bg-amber-400" : "bg-rose-400"}`} />
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between gap-2"><strong className="text-white">{step.agentName}</strong><span suppressHydrationWarning className="font-mono text-[10px] text-slate-500">{step.durationMs}ms · {new Date(step.timestamp).toLocaleTimeString()}</span></div>
                          <p className="text-slate-300 mt-0.5">{step.summary}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                  {selectedIncident.codeFix && (
                    <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="text-xs font-semibold uppercase tracking-wider text-amber-400 flex items-center gap-1.5"><Code2 className="w-4 h-4" />AI Code Fix ({selectedIncident.codeFix.filePath})</h3>
                        <button onClick={() => copyText("patch", selectedIncident.codeFix!.fixedSnippet)} className="px-2.5 py-1 rounded border border-slate-700 bg-slate-800 text-[11px] text-slate-200 inline-flex items-center gap-1"><Copy className="w-3 h-3" />{copiedId === "patch" ? "Copied!" : "Copy Patch"}</button>
                      </div>
                      <p className="text-xs text-slate-400">{selectedIncident.codeFix.issueSummary}</p>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
                        <pre className="p-3 rounded-lg bg-rose-950/30 border border-rose-500/25 text-rose-200 overflow-x-auto">{selectedIncident.codeFix.buggySnippet}</pre>
                        <pre className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-500/25 text-emerald-200 overflow-x-auto">{selectedIncident.codeFix.fixedSnippet}</pre>
                      </div>
                      <p className="text-xs text-slate-300">{selectedIncident.codeFix.explanation}</p>
                    </div>
                  )}
                  {selectedIncident.verification && (
                    <div className={`rounded-xl border p-4 ${selectedIncident.verification.verified ? "border-emerald-500/35 bg-emerald-500/10" : "border-rose-500/35 bg-rose-500/10"}`}>
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-300 flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4" />Recovery Verification</h3>
                      <p className="text-xs text-slate-100 mt-1">{selectedIncident.verification.summary}</p>
                    </div>
                  )}
                </div>
              </section>
            ) : <div className={`lg:col-span-8 ${CARD} p-10 text-center text-slate-400 text-sm`}>No incidents recorded yet.</div>}
          </div>
        )}

        {activeTab === "reports" && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <form onSubmit={handleSaveSettings} className={`lg:col-span-4 ${CARD} p-5 space-y-4 h-fit`}>
              <h2 className="text-sm font-bold text-white flex items-center gap-2"><Send className="w-4 h-4 text-cyan-400" />Report Delivery & Gemini Key</h2>
              <div><label className="block text-xs text-slate-300 mb-1">Report Webhook URL (SSRF-Protected)</label><input value={webhookInput} onChange={(e) => setWebhookInput(e.target.value)} placeholder="https://hooks.slack.com/services/..." className={`${INP} font-mono text-cyan-200`} /></div>
              <div><label className="block text-xs text-slate-300 mb-1">Operator Report Email</label><input type="email" value={emailInput} onChange={(e) => setEmailInput(e.target.value)} className={INP} /></div>
              <div><label className="block text-xs text-slate-300 mb-1">Gemini API Key Override <span className="text-slate-500">({data.settings.hasCustomGeminiKey ? "Stored" : "Optional"})</span></label><input type="password" value={geminiKeyInput} onChange={(e) => setGeminiKeyInput(e.target.value)} placeholder="AIza... (stored server-side)" className={`${INP} font-mono`} /></div>
              <label className="flex items-center justify-between text-xs text-slate-300"><span>Auto-dispatch report</span><input type="checkbox" checked={autoDispatchInput} onChange={(e) => setAutoDispatchInput(e.target.checked)} className="accent-cyan-500 w-4 h-4" /></label>
              <label className="flex items-center justify-between text-xs text-slate-300"><span>Slack-compatible JSON</span><input type="checkbox" checked={slackFormatInput} onChange={(e) => setSlackFormatInput(e.target.checked)} className="accent-cyan-500 w-4 h-4" /></label>
              <button type="submit" disabled={busyAction === "save"} className="w-full py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition">Save Delivery & AI Settings</button>
            </form>
            <section className="lg:col-span-8 space-y-3">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Delivered Reports Inbox ({data.inbox.length})</h2>
              {data.inbox.length === 0 ? <div className={`${CARD} p-8 text-center text-xs text-slate-400`}>No reports delivered yet.</div> : data.inbox.map((item) => {
                const inc = data.incidents.find((i) => i.id === item.incidentId);
                return (
                  <div key={item.id} className={`${CARD} p-4 space-y-2`}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-mono ${item.status === "delivered" ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30" : "bg-rose-500/15 text-rose-300 border border-rose-500/30"}`}>{item.status.toUpperCase()} {item.statusCode ? `(${item.statusCode})` : ""}</span>
                        <span className="text-xs font-semibold text-white">{item.websiteName}</span>
                        <span className="text-[11px] text-slate-400">via {item.channel} → {item.destination}</span>
                      </div>
                      <span suppressHydrationWarning className="font-mono text-[10px] text-slate-500">{new Date(item.sentAt).toLocaleString()}</span>
                    </div>
                    <p className="text-xs text-slate-300">{item.preview}</p>
                    {inc && <button onClick={() => setReportModalIncidentId(inc.id)} className="px-3 py-1 rounded-lg border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/20 text-xs text-cyan-300">View Full Report & Export</button>}
                  </div>
                );
              })}
            </section>
          </div>
        )}

        {activeTab === "security" && (
          <div className="space-y-5">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="rounded-2xl border border-emerald-500/30 bg-emerald-500/5 p-4 space-y-1.5"><h3 className="text-xs font-bold text-emerald-300 flex items-center gap-1.5"><ShieldCheck className="w-4 h-4" />Zero-Trust Auth & Isolation</h3><p className="text-xs text-slate-300 leading-relaxed">Salted scrypt hashing, HMAC-SHA256 HttpOnly cookies, CSRF Origin enforcement, and strict per-user tenant isolation.</p></div>
              <div className="rounded-2xl border border-cyan-500/30 bg-cyan-500/5 p-4 space-y-1.5"><h3 className="text-xs font-bold text-cyan-300 flex items-center gap-1.5"><Lock className="w-4 h-4" />SSRF & Secret Redaction</h3><p className="text-xs text-slate-300 leading-relaxed">DNS pre-flight & CIDR firewall blocks loopback, RFC1918 private IPs, and cloud metadata (169.254.169.254). Secrets redacted before AI/logs.</p></div>
              <div className="rounded-2xl border border-amber-500/30 bg-amber-500/5 p-4 space-y-1.5"><h3 className="text-xs font-bold text-amber-300 flex items-center gap-1.5"><ShieldAlert className="w-4 h-4" />Rate Limiting & CSP Headers</h3><p className="text-xs text-slate-300 leading-relaxed">Sliding-window rate limiters protect auth, telemetry, and probes. Edge proxy enforces CSP, HSTS, X-Frame-Options: DENY, and nosniff.</p></div>
            </div>
            <div className={`${CARD} p-5 space-y-3`}>
              <div className="flex items-center justify-between"><h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Tenant Security Audit Log ({data.auditEvents.length})</h2><span className="text-[11px] font-mono text-slate-500">{data.user.email}</span></div>
              <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                {data.auditEvents.map((ev) => (
                  <div key={ev.id} className="rounded-xl border border-slate-800/80 bg-slate-950/70 p-3 text-xs flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold ${ev.severity === "critical" ? "bg-rose-500/20 text-rose-300" : ev.severity === "warn" ? "bg-amber-500/20 text-amber-300" : "bg-emerald-500/15 text-emerald-300"}`}>{ev.eventType}</span>
                      <span className="text-slate-200 truncate">{ev.detail}</span>
                    </div>
                    <span suppressHydrationWarning className="font-mono text-[10px] text-slate-500 shrink-0">{ev.ipAddress} · {new Date(ev.timestamp).toLocaleString()}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === "integration" && selectedSite && (
          <div className="space-y-5">
            <div className={`${CARD} p-5 space-y-4`}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div><h2 className="text-base font-bold text-white flex items-center gap-2"><KeyRound className="w-5 h-5 text-cyan-400" />API Key Integration ({selectedSite.name})</h2><p className="text-xs text-slate-400 mt-0.5">Stream server errors, traffic spikes, and logs using your site&apos;s API key.</p></div>
                <span className="font-mono text-xs px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-emerald-300">{selectedSite.apiKey}</span>
              </div>
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 space-y-2">
                  <div className="flex items-center justify-between"><span className="text-xs font-semibold text-cyan-300">1. Push Errors & Telemetry (cURL)</span><button onClick={() => copyText("curl", `curl -X POST "${originHost}/api/v1/telemetry" -H "Content-Type: application/json" -H "x-cyberproxy-key: ${selectedSite.apiKey}" -d '{"statusCode":500,"latencyMs":1420,"errorRatePercent":35,"rps":1800,"cpuPercent":88,"memoryPercent":84,"logs":[{"level":"ERROR","service":"api","message":"DB Pool Exhausted"}]}'`)} className="text-[11px] text-slate-400 hover:text-white inline-flex items-center gap-1"><Copy className="w-3 h-3" />{copiedId === "curl" ? "Copied!" : "Copy"}</button></div>
                  <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">{`curl -X POST "${originHost}/api/v1/telemetry" \\\n  -H "Content-Type: application/json" \\\n  -H "x-cyberproxy-key: ${selectedSite.apiKey}" \\\n  -d '{"statusCode":500,"latencyMs":1420,"errorRatePercent":35,"rps":1800,"logs":[{"level":"ERROR","service":"checkout","message":"PoolExhaustedError"}]}'`}</pre>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 space-y-2">
                  <div className="flex items-center justify-between"><span className="text-xs font-semibold text-emerald-300">2. Authorized Self-Healing Webhook</span><button onClick={() => copyText("hook", `export async function POST(req: Request) {\n  if (req.headers.get("x-cyberproxy-key") !== process.env.CYBERPROXY_KEY) return Response.json({ error: "Unauthorized" }, { status: 401 });\n  const { actionType } = await req.json();\n  return Response.json({ ok: true, executed: actionType });\n}`)} className="text-[11px] text-slate-400 hover:text-white inline-flex items-center gap-1"><Copy className="w-3 h-3" />{copiedId === "hook" ? "Copied!" : "Copy"}</button></div>
                  <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">{`export async function POST(req: Request) {\n  if (req.headers.get("x-cyberproxy-key") !== process.env.CYBERPROXY_KEY) {\n    return Response.json({ error: "Unauthorized" }, { status: 401 });\n  }\n  const { actionType } = await req.json();\n  return Response.json({ ok: true, executed: actionType });\n}`}</pre>
                </div>
              </div>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className={`${CARD} p-5 space-y-1.5`}><h3 className="text-sm font-bold text-cyan-300 flex items-center gap-2"><Globe className="w-4 h-4" />1. Observation</h3><p className="text-xs text-slate-300">SSRF-guarded probes & API-key telemetry compute rolling Z-scores across latency, RPS, CPU, memory, and HTTP errors.</p></div>
              <div className={`${CARD} p-5 space-y-1.5`}><h3 className="text-sm font-bold text-emerald-300 flex items-center gap-2"><Bot className="w-4 h-4" />2. Gemini 4 Hydrogen</h3><p className="text-xs text-slate-300">Secret-redacted logs feed structured JSON inference to pinpoint root cause and generate ready-to-apply code fixes.</p></div>
              <div className={`${CARD} p-5 space-y-1.5`}><h3 className="text-sm font-bold text-amber-300 flex items-center gap-2"><ShieldCheck className="w-4 h-4" />3. Safeguards & Reports</h3><p className="text-xs text-slate-300">Safe fixes auto-heal and verify HTTP 200; high-risk rollbacks require human approval before dispatching reports.</p></div>
            </div>
          </div>
        )}
      </main>

      <AddTargetModal open={showAddModal} onClose={() => setShowAddModal(false)} onCreated={() => void fetchState()} />
      <IncidentReportModal incident={reportModalIncident} onClose={() => setReportModalIncidentId(null)} onDispatched={() => void fetchState()} />
    </div>
  );
}
