"use client";

import React, { useState } from "react";
import { KeyRound, Globe, ShieldCheck, X, Sparkles } from "lucide-react";
import { validateEmailSyntax } from "@/lib/email-validation";

interface AddTargetModalProps {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}

export function AddTargetModal({ open, onClose, onCreated }: AddTargetModalProps) {
  const [name, setName] = useState("");
  const [url, setUrl] = useState("https://");
  const [environment, setEnvironment] = useState<"production" | "staging" | "sandbox">("production");
  const [apiKey, setApiKey] = useState("");
  const [apiKeyHeader, setApiKeyHeader] = useState("x-cyberproxy-key");
  const [remediationWebhookUrl, setRemediationWebhookUrl] = useState("");
  const [reportWebhookUrl, setReportWebhookUrl] = useState("");
  const [reportEmail, setReportEmail] = useState("");
  const [autoHealEnabled, setAutoHealEnabled] = useState(true);
  const [requireApprovalForHighRisk, setRequireApprovalForHighRisk] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  function generateLocalPreviewKey() {
    const chars = "abcdef0123456789";
    let token = "cp_live_";
    for (let i = 0; i < 24; i++) {
      token += chars[Math.floor(Math.random() * chars.length)];
    }
    setApiKey(token);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (reportEmail.trim()) {
      const check = validateEmailSyntax(reportEmail, { allowDemo: true });
      if (!check.ok) {
        setError(check.reason);
        return;
      }
    }
    setSubmitting(true);
    setError(null);

    try {
      const res = await fetch("/api/targets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name,
          url,
          environment,
          apiKey: apiKey.trim() || undefined,
          apiKeyHeader,
          remediationWebhookUrl,
          reportWebhookUrl,
          reportEmail,
          autoHealEnabled,
          requireApprovalForHighRisk,
        }),
      });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) {
        throw new Error(json.error ?? "Failed to register website");
      }
      setName("");
      setUrl("https://");
      setApiKey("");
      setRemediationWebhookUrl("");
      onCreated();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register target");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Connect External Website via API Key"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
    >
      <div className="w-full max-w-xl rounded-2xl border border-cyan-500/30 bg-[#0b1120] shadow-2xl shadow-cyan-950/50 overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-900/50">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-cyan-500/15 text-cyan-400">
              <Globe className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">
                Connect External Website via API Key
              </h2>
              <p className="text-xs text-slate-400">
                Cyber Proxy probes the endpoint, ingests logs, auto-heals via AI, and sends reports.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4 max-h-[80vh] overflow-y-auto">
          {error && (
            <div className="p-3 rounded-lg border border-rose-500/40 bg-rose-500/10 text-rose-300 text-xs">
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Website / Service Name
              </label>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Acme Storefront API"
                className="w-full rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Environment
              </label>
              <select
                value={environment}
                onChange={(e) =>
                  setEnvironment(e.target.value as "production" | "staging" | "sandbox")
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="production">Production</option>
                <option value="staging">Staging</option>
                <option value="sandbox">Sandbox</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Target Health / Website URL
            </label>
            <input
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://your-website.com/api/health"
              className="w-full rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-sm font-mono text-cyan-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Target API Key (for probes, log stream & healing)
              </label>
              <div className="flex gap-2">
                <input
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Leave blank to auto-generate cp_live_..."
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-xs font-mono text-emerald-300 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={generateLocalPreviewKey}
                  className="px-2.5 py-2 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 inline-flex items-center gap-1"
                >
                  <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
                  Gen
                </button>
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Auth Header
              </label>
              <input
                value={apiKeyHeader}
                onChange={(e) => setApiKeyHeader(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-xs font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Authorized Self-Healing Webhook URL (optional)
            </label>
            <input
              value={remediationWebhookUrl}
              onChange={(e) => setRemediationWebhookUrl(e.target.value)}
              placeholder="https://your-website.com/api/cyberproxy/remediate"
              className="w-full rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <p className="text-[11px] text-slate-500 mt-1">
              Called with your API key when Cyber Proxy executes authorized fixes (restart, rate-limit, scale).
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Report Webhook (Slack / Discord / Custom)
              </label>
              <input
                value={reportWebhookUrl}
                onChange={(e) => setReportWebhookUrl(e.target.value)}
                placeholder="https://hooks.slack.com/services/..."
                className="w-full rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Operator Report Email
              </label>
              <input
                type="email"
                value={reportEmail}
                onChange={(e) => setReportEmail(e.target.value)}
                placeholder="sre@company.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 space-y-2.5">
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-xs text-slate-200 flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                Autonomous AI Self-Healing (Low & Medium Risk)
              </span>
              <input
                type="checkbox"
                checked={autoHealEnabled}
                onChange={(e) => setAutoHealEnabled(e.target.checked)}
                className="accent-cyan-500 w-4 h-4"
              />
            </label>
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-xs text-slate-200 flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-amber-400" />
                Require Human Approval for High-Risk Actions (Rollbacks)
              </span>
              <input
                type="checkbox"
                checked={requireApprovalForHighRisk}
                onChange={(e) => setRequireApprovalForHighRisk(e.target.checked)}
                className="accent-amber-500 w-4 h-4"
              />
            </label>
          </div>

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg text-xs font-medium text-slate-300 hover:bg-slate-800 transition"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50"
            >
              {submitting ? "Connecting & Probing..." : "Connect & Run Initial Probe"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
