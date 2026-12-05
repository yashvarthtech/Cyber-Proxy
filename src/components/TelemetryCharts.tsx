"use client";

import React from "react";
import type { TelemetryPoint } from "@/lib/types";

interface TelemetryChartsProps {
  points: TelemetryPoint[];
  websiteName: string;
}

function buildPolyline(
  values: number[],
  width: number,
  height: number,
  maxVal: number
): { line: string; area: string; coords: Array<{ x: number; y: number }> } {
  if (values.length === 0) {
    return { line: "", area: "", coords: [] };
  }
  const padX = 8;
  const padY = 10;
  const usableW = width - padX * 2;
  const usableH = height - padY * 2;
  const safeMax = Math.max(maxVal, 1);

  const coords = values.map((v, idx) => {
    const x =
      values.length === 1
        ? width / 2
        : padX + (idx / (values.length - 1)) * usableW;
    const clamped = Math.max(0, Math.min(v, safeMax));
    const y = padY + usableH - (clamped / safeMax) * usableH;
    return { x, y };
  });

  const line = coords
    .map((c, i) => `${i === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`)
    .join(" ");
  const area = `${line} L ${coords[coords.length - 1].x.toFixed(1)} ${height - padY} L ${coords[0].x.toFixed(1)} ${height - padY} Z`;

  return { line, area, coords };
}

export function TelemetryCharts({ points, websiteName }: TelemetryChartsProps) {
  const recent = points.slice(-24);
  const w = 440;
  const h = 132;

  const latencies = recent.map((p) => p.latencyMs);
  const maxLatency = Math.max(250, ...latencies, 100);
  const latGeom = buildPolyline(latencies, w, h, maxLatency);

  const rpsValues = recent.map((p) => p.rps);
  const maxRps = Math.max(400, ...rpsValues, 100);
  const rpsGeom = buildPolyline(rpsValues, w, h, maxRps);

  const latest = recent[recent.length - 1];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* Latency & Anomaly Spike Chart */}
      <div className="rounded-xl border border-slate-800/80 bg-[#0b1120]/90 p-4">
        <div className="flex items-center justify-between mb-2">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">
              Response Latency & Anomaly Points
            </p>
            <p className="text-xs text-slate-500">{websiteName}</p>
          </div>
          <div className="text-right">
            <span
              className={`font-mono text-lg font-semibold ${
                (latest?.latencyMs ?? 0) > 600
                  ? "text-rose-400"
                  : (latest?.latencyMs ?? 0) > 250
                    ? "text-amber-400"
                    : "text-cyan-400"
              }`}
            >
              {latest ? `${Math.round(latest.latencyMs)}ms` : "—"}
            </span>
            <p className="text-[10px] text-slate-500 font-mono">
              peak {Math.round(maxLatency)}ms
            </p>
          </div>
        </div>

        <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-32 overflow-visible">
          <defs>
            <linearGradient id="latFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#06b6d4" stopOpacity="0.32" />
              <stop offset="100%" stopColor="#06b6d4" stopOpacity="0.0" />
            </linearGradient>
          </defs>
          {[0.25, 0.5, 0.75].map((ratio) => (
            <line
              key={ratio}
              x1={8}
              x2={w - 8}
              y1={10 + (h - 20) * ratio}
              y2={10 + (h - 20) * ratio}
              stroke="rgba(148,163,184,0.1)"
              strokeDasharray="4 4"
            />
          ))}
          {latGeom.area && <path d={latGeom.area} fill="url(#latFill)" />}
          {latGeom.line && (
            <path
              d={latGeom.line}
              fill="none"
              stroke="#06b6d4"
              strokeWidth="2"
              strokeLinejoin="round"
            />
          )}
          {latGeom.coords.map((pt, idx) => {
            const sample = recent[idx];
            const isAnom = sample?.isAnomaly;
            return (
              <circle
                key={sample?.id ?? idx}
                cx={pt.x}
                cy={pt.y}
                r={isAnom ? 4.5 : 2}
                fill={isAnom ? "#f43f5e" : "#22d3ee"}
                stroke={isAnom ? "#ffe4e6" : "none"}
                strokeWidth={isAnom ? 1.5 : 0}
              />
            );
          })}
        </svg>
        <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 mt-1">
          <span>-24 probes</span>
          <span className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-cyan-400" /> Baseline
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-rose-500" /> Anomaly
            </span>
          </span>
          <span>Live</span>
        </div>
      </div>

      {/* Traffic RPS & Error Rate Chart */}
      <div className="rounded-xl border border-slate-800/80 bg-[#0b1120]/90 p-4">
        <div className="flex items-center justify-between mb-2">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">
              Traffic Throughput & Error Rate
            </p>
            <p className="text-xs text-slate-500">Requests/sec vs HTTP 4xx/5xx %</p>
          </div>
          <div className="text-right">
            <span className="font-mono text-lg font-semibold text-emerald-400">
              {latest ? `${Math.round(latest.rps)} req/s` : "—"}
            </span>
            <p
              className={`text-[10px] font-mono ${
                (latest?.errorRatePercent ?? 0) >= 5
                  ? "text-rose-400"
                  : "text-slate-500"
              }`}
            >
              err {(latest?.errorRatePercent ?? 0).toFixed(1)}%
            </p>
          </div>
        </div>

        <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-32 overflow-visible">
          <defs>
            <linearGradient id="rpsFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10b981" stopOpacity="0.3" />
              <stop offset="100%" stopColor="#10b981" stopOpacity="0.0" />
            </linearGradient>
          </defs>
          {[0.25, 0.5, 0.75].map((ratio) => (
            <line
              key={ratio}
              x1={8}
              x2={w - 8}
              y1={10 + (h - 20) * ratio}
              y2={10 + (h - 20) * ratio}
              stroke="rgba(148,163,184,0.1)"
              strokeDasharray="4 4"
            />
          ))}
          {rpsGeom.area && <path d={rpsGeom.area} fill="url(#rpsFill)" />}
          {rpsGeom.line && (
            <path
              d={rpsGeom.line}
              fill="none"
              stroke="#10b981"
              strokeWidth="2"
              strokeLinejoin="round"
            />
          )}
          {recent.map((sample, idx) => {
            if (sample.errorRatePercent < 3) return null;
            const x =
              recent.length === 1
                ? w / 2
                : 8 + (idx / (recent.length - 1)) * (w - 16);
            const barH = Math.min(h - 20, (sample.errorRatePercent / 100) * (h - 20));
            return (
              <rect
                key={`err_${sample.id}`}
                x={x - 3}
                y={h - 10 - barH}
                width={6}
                height={barH}
                rx={2}
                fill="rgba(244, 63, 94, 0.75)"
              />
            );
          })}
        </svg>
        <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 mt-1">
          <span>-24 probes</span>
          <span className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-emerald-400" /> Throughput (RPS)
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="w-2 h-2 rounded-sm bg-rose-500" /> Error %
            </span>
          </span>
          <span>Live</span>
        </div>
      </div>
    </div>
  );
}
