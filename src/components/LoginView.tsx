"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  Eye,
  EyeOff,
  Lock,
  Mail,
  Shield,
  ShieldCheck,
  User,
} from "lucide-react";
import { validateEmailSyntax } from "@/lib/email-validation";

export function LoginView() {
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const emailValidation =
    email.trim().length > 0
      ? validateEmailSyntax(email, { allowDemo: mode === "login" })
      : null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const check = validateEmailSyntax(email, { allowDemo: mode === "login" });
    if (!check.ok) {
      setError(check.reason);
      return;
    }

    setSubmitting(true);
    setError(null);

    try {
      const endpoint =
        mode === "login" ? "/api/auth/login" : "/api/auth/register";
      const payload =
        mode === "login" ? { email, password } : { name, email, password };

      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = (await res.json()) as { error?: string };
      if (!res.ok) {
        throw new Error(json.error ?? "Authentication failed");
      }
      router.push("/");
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  }

  function fillDemoAccount(demoEmail: string, demoPassword: string) {
    setMode("login");
    setEmail(demoEmail);
    setPassword(demoPassword);
    setError(null);
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-4 sm:p-6">
      <div className="w-full max-w-md space-y-6">
        {/* Brand Header */}
        <div className="text-center space-y-2">
          <div className="mx-auto w-12 h-12 rounded-2xl bg-gradient-to-br from-cyan-500/20 to-emerald-500/15 border border-cyan-500/40 flex items-center justify-center shadow-lg shadow-cyan-950/50">
            <Shield className="w-6 h-6 text-cyan-400" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Cyber Proxy
          </h1>
          <p className="text-xs text-slate-400">
            Zero-Trust Autonomous Website Monitoring & Self-Healing Sentinel
          </p>
        </div>

        {/* Auth Card */}
        <div className="rounded-2xl border border-slate-800/80 bg-[#0b1120]/90 backdrop-blur-md p-6 sm:p-7 shadow-2xl shadow-black/50 space-y-5">
          {/* Mode Switcher */}
          <div className="grid grid-cols-2 gap-1.5 p-1 rounded-xl bg-slate-950/80 border border-slate-800/80">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError(null);
              }}
              className={`py-2 rounded-lg text-xs font-semibold transition ${
                mode === "login"
                  ? "bg-slate-800 text-white shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("register");
                setError(null);
              }}
              className={`py-2 rounded-lg text-xs font-semibold transition ${
                mode === "register"
                  ? "bg-slate-800 text-white shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Create Account
            </button>
          </div>

          {error && (
            <div className="p-3 rounded-xl border border-rose-500/40 bg-rose-500/10 text-rose-200 text-xs">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === "register" && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Full Name
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    required
                    minLength={2}
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Jordan Taylor"
                    className="w-full rounded-xl border border-slate-800 bg-slate-950/70 pl-9 pr-3 py-2.5 text-sm text-white placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Work Email
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  required
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className={`w-full rounded-xl border bg-slate-950/70 pl-9 pr-3 py-2.5 text-sm text-white placeholder:text-slate-600 focus:outline-none ${
                    emailValidation && !emailValidation.ok
                      ? "border-rose-500/60 focus:border-rose-400"
                      : emailValidation?.ok
                        ? "border-emerald-500/50 focus:border-emerald-400"
                        : "border-slate-800 focus:border-cyan-500"
                  }`}
                />
              </div>
              {emailValidation && !emailValidation.ok && (
                <p className="text-[11px] text-rose-300 mt-1">{emailValidation.reason}</p>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  required
                  minLength={mode === "register" ? 8 : 1}
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === "register" ? "Minimum 8 characters" : "••••••••••••"}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950/70 pl-9 pr-10 py-2.5 text-sm text-white placeholder:text-slate-600 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
                >
                  {showPassword ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm inline-flex items-center justify-center gap-2 transition shadow-lg shadow-cyan-500/20 disabled:opacity-50"
            >
              {submitting
                ? "Verifying..."
                : mode === "login"
                  ? "Sign In to Workspace"
                  : "Create Isolated Workspace"}
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          {/* Demo Tenant Accounts for Multi-User Testing */}
          <div className="pt-4 border-t border-slate-800/80 space-y-2.5">
            <p className="text-[11px] text-slate-400 flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              Quick Demo Accounts (Strict Tenant Isolation)
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() =>
                  fillDemoAccount("alex@cyberproxy.dev", "Sentinel#2026!")
                }
                className="text-left rounded-xl border border-slate-800 bg-slate-950/60 hover:border-cyan-500/40 px-3 py-2 transition"
              >
                <span className="block text-xs font-semibold text-white">
                  Alex Mercer (Admin)
                </span>
                <span className="block text-[10px] font-mono text-slate-400 truncate">
                  alex@cyberproxy.dev
                </span>
              </button>
              <button
                type="button"
                onClick={() =>
                  fillDemoAccount("sarah@acme-ops.io", "AcmeGuard#2026!")
                }
                className="text-left rounded-xl border border-slate-800 bg-slate-950/60 hover:border-emerald-500/40 px-3 py-2 transition"
              >
                <span className="block text-xs font-semibold text-white">
                  Sarah Chen (Tenant 2)
                </span>
                <span className="block text-[10px] font-mono text-slate-400 truncate">
                  sarah@acme-ops.io
                </span>
              </button>
            </div>
          </div>
        </div>

        {/* Security Assurance Footer */}
        <p className="text-center text-[11px] text-slate-500 font-mono">
          Scrypt Salted Hash · HMAC-SHA256 HttpOnly Session · SSRF & CSP Shielded
        </p>
      </div>
    </div>
  );
}
