import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Cyber Proxy | Autonomous AI Operations & Self-Healing Sentinel",
  description:
    "TRIVORA 2026 Project Sentinel: Monitor external websites via API keys, detect anomalies, run Gemini AI root cause analysis, auto-heal failures with safeguards, verify recovery, and dispatch reports.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark h-full antialiased">
      <body className="min-h-full bg-[#050811] text-slate-100 font-sans selection:bg-cyan-500/30 selection:text-cyan-100">
        {children}
      </body>
    </html>
  );
}
