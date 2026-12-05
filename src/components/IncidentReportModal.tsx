"use client";

import React, { useState } from "react";
import {
  CheckCircle2,
  Copy,
  Download,
  FileText,
  Printer,
  Send,
  ShieldCheck,
  X,
} from "lucide-react";
import type { Incident } from "@/lib/types";

interface IncidentReportModalProps {
  incident: Incident | null;
  onClose: () => void;
  onDispatched: () => void;
}

export function IncidentReportModal({
  incident,
  onClose,
  onDispatched,
}: IncidentReportModalProps) {
  const [sending, setSending] = useState(false);
  const [copied, setCopied] = useState(false);
  const [receiptMsg, setReceiptMsg] = useState<string | null>(null);

  if (!incident) return null;

  const report = incident.report;
  const markdown =
    report?.markdownContent ??
    `# Cyber Proxy Incident Report\n\n- **Target:** ${incident.websiteName}\n- **Root Cause:** ${incident.rootCause}\n- **Status:** ${incident.status}`;

  async function handleDispatch() {
    if (!incident) return;
    setSending(true);
    setReceiptMsg(null);
    try {
      const res = await fetch(`/api/reports/${incident.id}/dispatch`, {
        method: "POST",
      });
      const json = (await res.json()) as {
        report?: { deliveryReceipt?: string };
        error?: string;
      };
      if (!res.ok) throw new Error(json.error ?? "Dispatch failed");
      setReceiptMsg(json.report?.deliveryReceipt ?? "Report dispatched successfully");
      onDispatched();
    } catch (err) {
      setReceiptMsg(err instanceof Error ? err.message : "Dispatch failed");
    } finally {
      setSending(false);
    }
  }

  function handleDownload(ext: "md" | "json") {
    if (!incident) return;
    const content =
      ext === "md" ? markdown : JSON.stringify(incident, null, 2);
    const mime = ext === "md" ? "text/markdown" : "application/json";
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cyberproxy-report-${incident.id}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleCopy() {
    await navigator.clipboard.writeText(markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Post-Incident Self-Healing Report"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4"
    >
      <div className="w-full max-w-3xl rounded-2xl border border-emerald-500/30 bg-[#0b1120] shadow-2xl overflow-hidden flex flex-col max-h-[88vh]">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-900/60">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-emerald-500/15 text-emerald-400">
              <FileText className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">
                Post-Incident Self-Healing Report
              </h2>
              <p className="text-xs text-slate-400 font-mono">
                {incident.id} · {incident.websiteName} · AI: {incident.aiEngine}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close report modal"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto space-y-5 text-sm">
          {receiptMsg && (
            <div className="p-3 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 text-xs flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{receiptMsg}</span>
            </div>
          )}

          {/* KPI Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
              <p className="text-[11px] text-slate-400">Severity & Status</p>
              <p className="font-mono font-semibold text-white mt-0.5">
                {incident.severity} · {incident.status.toUpperCase()}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
              <p className="text-[11px] text-slate-400">MTTR</p>
              <p className="font-mono font-semibold text-emerald-400 mt-0.5">
                {report ? `${report.mttrSeconds}s` : "Active"}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
              <p className="text-[11px] text-slate-400">AI Confidence / Eval</p>
              <p className="font-mono font-semibold text-cyan-400 mt-0.5">
                {incident.confidenceScore}% / {incident.aiEvaluationScore}%
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
              <p className="text-[11px] text-slate-400">Latency Recovery</p>
              <p className="font-mono font-semibold text-white mt-0.5">
                {incident.metricsBefore.latencyMs}ms →{" "}
                {incident.verification?.postLatencyMs ?? "—"}ms
              </p>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
              Executive Summary
            </h3>
            <p className="text-slate-200 leading-relaxed text-xs sm:text-sm">
              {report?.executiveSummary ?? incident.rootCause}
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-rose-400">
                Root Cause & Correlated Evidence
              </h3>
              <p className="text-xs text-slate-200 leading-relaxed">
                {incident.rootCause}
              </p>
              <ul className="text-[11px] text-slate-400 space-y-1 pt-1 list-disc list-inside">
                {incident.correlatedSignals.map((sig, i) => (
                  <li key={i}>{sig}</li>
                ))}
              </ul>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-400 flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5" />
                Executed Remediation & Verification
              </h3>
              <ul className="text-xs text-slate-200 space-y-1.5">
                {incident.remediationPlan.map((act) => (
                  <li key={act.id} className="flex items-start gap-2">
                    <span
                      className={`mt-1 w-2 h-2 rounded-full shrink-0 ${
                        act.executed ? "bg-emerald-400" : "bg-amber-400"
                      }`}
                    />
                    <span>
                      <strong className="text-white">{act.title}</strong>
                      <span className="block text-[11px] text-slate-400">
                        {act.executionResult ?? "Pending approval"}
                      </span>
                    </span>
                  </li>
                ))}
              </ul>
              {incident.verification && (
                <p className="text-[11px] text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 rounded-lg p-2 mt-2">
                  {incident.verification.summary}
                </p>
              )}
            </div>
          </div>

          {incident.codeFix && (
            <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-amber-400">
                  AI-Generated Code Patch ({incident.codeFix.filePath})
                </h3>
                <span className="text-[11px] text-slate-400">
                  {incident.codeFix.issueSummary}
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
                <pre className="p-3 rounded-lg bg-rose-950/30 border border-rose-500/25 text-rose-200 overflow-x-auto">
                  {incident.codeFix.buggySnippet}
                </pre>
                <pre className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-500/25 text-emerald-200 overflow-x-auto">
                  {incident.codeFix.fixedSnippet}
                </pre>
              </div>
              <p className="text-xs text-slate-400">{incident.codeFix.explanation}</p>
            </div>
          )}

          {report?.costAndReliabilityNote && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-3.5 text-xs text-slate-300">
              <strong className="text-cyan-400">Cloud Cost & Reliability Note:</strong>{" "}
              {report.costAndReliabilityNote}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 px-6 py-4 border-t border-slate-800 bg-slate-900/60">
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={handleCopy}
              className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 inline-flex items-center gap-1.5"
            >
              <Copy className="w-3.5 h-3.5" />
              {copied ? "Copied!" : "Copy MD"}
            </button>
            <button
              onClick={() => handleDownload("md")}
              className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 inline-flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              .MD
            </button>
            <button
              onClick={() => handleDownload("json")}
              className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 inline-flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              .JSON
            </button>
            <button
              onClick={() => window.print()}
              className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 inline-flex items-center gap-1.5"
            >
              <Printer className="w-3.5 h-3.5" />
              Print / PDF
            </button>
          </div>
          <button
            onClick={handleDispatch}
            disabled={sending}
            className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs inline-flex items-center gap-1.5 transition disabled:opacity-50"
          >
            <Send className="w-3.5 h-3.5" />
            {sending ? "Dispatching..." : "Send Report to Webhook / Inbox"}
          </button>
        </div>
      </div>
    </div>
  );
}
