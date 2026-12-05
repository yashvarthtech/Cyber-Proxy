import type { LogEntry, MonitoredWebsite, TelemetryPoint } from "./types";

export interface AnomalyAssessment {
  isAnomaly: boolean;
  anomalyScore: number;
  severity: "P1-Critical" | "P2-High" | "P3-Medium" | "Normal";
  category:
    | "server_error"
    | "high_traffic"
    | "memory_leak"
    | "bad_deployment"
    | "dependency_failure"
    | "availability_drop";
  signals: string[];
  zScores: {
    latency: number;
    errorRate: number;
    rps: number;
    cpu: number;
    memory: number;
  };
}

function mean(values: number[]): number {
  if (values.length === 0) return 0;
  return values.reduce((acc, v) => acc + v, 0) / values.length;
}

function stdDev(values: number[], avg: number, minFloor: number): number {
  if (values.length < 2) return minFloor;
  const variance =
    values.reduce((acc, v) => acc + Math.pow(v - avg, 2), 0) / values.length;
  return Math.max(Math.sqrt(variance), minFloor);
}

/**
 * Computes statistical Z-scores against healthy rolling telemetry baseline
 * and correlates HTTP status codes, resource spikes, and recent error logs.
 */
export function evaluateTelemetryAnomaly(
  website: MonitoredWebsite,
  history: TelemetryPoint[],
  currentSample: {
    statusCode: number;
    latencyMs: number;
    errorRatePercent: number;
    rps: number;
    cpuPercent: number;
    memoryPercent: number;
  },
  recentLogs: LogEntry[]
): AnomalyAssessment {
  const healthyBaseline = history
    .filter((p) => p.websiteId === website.id && !p.isAnomaly)
    .slice(-20);

  const latencyBaseline =
    healthyBaseline.length > 0
      ? healthyBaseline.map((p) => p.latencyMs)
      : [48, 52, 55, 49, 53];
  const rpsBaseline =
    healthyBaseline.length > 0
      ? healthyBaseline.map((p) => p.rps)
      : [120, 130, 125, 118, 135];
  const cpuBaseline =
    healthyBaseline.length > 0
      ? healthyBaseline.map((p) => p.cpuPercent)
      : [24, 28, 26, 25, 29];
  const memBaseline =
    healthyBaseline.length > 0
      ? healthyBaseline.map((p) => p.memoryPercent)
      : [42, 44, 43, 45, 44];

  const latAvg = mean(latencyBaseline);
  const latStd = stdDev(latencyBaseline, latAvg, 25);
  const zLatency = Math.max(0, (currentSample.latencyMs - latAvg) / latStd);

  const rpsAvg = mean(rpsBaseline);
  const rpsStd = stdDev(rpsBaseline, rpsAvg, 35);
  const zRps = Math.max(0, (currentSample.rps - rpsAvg) / rpsStd);

  const cpuAvg = mean(cpuBaseline);
  const cpuStd = stdDev(cpuBaseline, cpuAvg, 8);
  const zCpu = Math.max(0, (currentSample.cpuPercent - cpuAvg) / cpuStd);

  const memAvg = mean(memBaseline);
  const memStd = stdDev(memBaseline, memAvg, 6);
  const zMemory = Math.max(0, (currentSample.memoryPercent - memAvg) / memStd);

  const zErrorRate = currentSample.errorRatePercent / 2.5;

  const signals: string[] = [];
  if (currentSample.statusCode >= 500 || currentSample.statusCode === 0) {
    signals.push(
      currentSample.statusCode === 0
        ? "Target endpoint unreachable / connection refused"
        : `HTTP ${currentSample.statusCode} Server Error response detected`
    );
  } else if (currentSample.statusCode === 429) {
    signals.push("HTTP 429 Rate Limit / Traffic Saturation observed");
  }

  if (currentSample.errorRatePercent >= 5) {
    signals.push(
      `Error rate spiked to ${currentSample.errorRatePercent.toFixed(1)}% (baseline < 0.5%)`
    );
  }
  if (zLatency >= 2.5 || currentSample.latencyMs > 600) {
    signals.push(
      `Latency anomaly: ${Math.round(currentSample.latencyMs)}ms (Z=${zLatency.toFixed(1)}σ above ${Math.round(latAvg)}ms baseline)`
    );
  }
  if (zRps >= 3.0 || currentSample.rps > rpsAvg * 3) {
    signals.push(
      `Unusual traffic burst: ${Math.round(currentSample.rps)} req/s (${(currentSample.rps / Math.max(rpsAvg, 1)).toFixed(1)}x baseline)`
    );
  }
  if (currentSample.memoryPercent >= 85 || zMemory >= 3.0) {
    signals.push(
      `Memory pressure critical: ${Math.round(currentSample.memoryPercent)}% heap utilization`
    );
  }
  if (currentSample.cpuPercent >= 85 || zCpu >= 3.0) {
    signals.push(
      `CPU saturation: ${Math.round(currentSample.cpuPercent)}% compute load`
    );
  }

  const errorLogs = recentLogs.filter(
    (l) => l.websiteId === website.id && (l.level === "ERROR" || l.level === "FATAL")
  );
  if (errorLogs.length > 0) {
    signals.push(
      `${errorLogs.length} correlated ERROR/FATAL log events ingested (latest: "${errorLogs[0].message.slice(0, 80)}")`
    );
  }

  const compositeScore = Math.min(
    10,
    Number(
      (
        Math.max(zLatency, zRps, zCpu, zMemory, zErrorRate) * 0.65 +
        (currentSample.statusCode >= 500 || currentSample.statusCode === 0 ? 4.0 : 0) +
        (currentSample.statusCode === 429 ? 2.5 : 0) +
        (errorLogs.length > 0 ? 1.5 : 0)
      ).toFixed(2)
    )
  );

  let category: AnomalyAssessment["category"] = "server_error";
  const logBlob = errorLogs.map((l) => `${l.message} ${l.stackTrace ?? ""}`).join(" ");

  if (/rollback|v2\.|TypeError|Cannot read properties|ReferenceError/i.test(logBlob)) {
    category = "bad_deployment";
  } else if (
    currentSample.statusCode === 429 ||
    zRps >= 3.0 ||
    /DDoS|rate limit|traffic burst|flood/i.test(logBlob)
  ) {
    category = "high_traffic";
  } else if (
    currentSample.memoryPercent >= 85 ||
    /heap|OutOfMemory|GC pause|leak/i.test(logBlob)
  ) {
    category = "memory_leak";
  } else if (/ECONNREFUSED|timeout|upstream|pool|postgres|redis/i.test(logBlob)) {
    category = "dependency_failure";
  } else if (currentSample.statusCode === 0) {
    category = "availability_drop";
  } else {
    category = "server_error";
  }

  const isAnomaly =
    currentSample.statusCode >= 400 ||
    currentSample.statusCode === 0 ||
    currentSample.errorRatePercent >= 3 ||
    compositeScore >= 2.8;

  let severity: AnomalyAssessment["severity"] = "Normal";
  if (isAnomaly) {
    if (
      currentSample.statusCode >= 500 ||
      currentSample.statusCode === 0 ||
      currentSample.errorRatePercent >= 15 ||
      compositeScore >= 6.5
    ) {
      severity = "P1-Critical";
    } else if (compositeScore >= 4.0 || currentSample.latencyMs >= 800) {
      severity = "P2-High";
    } else {
      severity = "P3-Medium";
    }
  }

  return {
    isAnomaly,
    anomalyScore: compositeScore,
    severity,
    category,
    signals,
    zScores: {
      latency: Number(zLatency.toFixed(2)),
      errorRate: Number(zErrorRate.toFixed(2)),
      rps: Number(zRps.toFixed(2)),
      cpu: Number(zCpu.toFixed(2)),
      memory: Number(zMemory.toFixed(2)),
    },
  };
}
