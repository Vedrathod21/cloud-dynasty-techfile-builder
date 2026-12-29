/**
 * Monitoring & Analytics engine.
 * Computes factual metrics, timeline buckets, model version comparisons,
 * and configurable threshold alerts strictly from observed trace events.
 * Missing metrics remain null — never fabricated.
 */

import type { AnalyticsSummary, TraceEvent } from "./models";

export interface AnalyticsThresholds {
  maxErrorRate?: number; // percentage 0–100
  maxLatencyMs?: number;
  minConfidence?: number; // 0–1
  maxRiskFlags?: number;
}

export const DEFAULT_THRESHOLDS = {
  maxErrorRate: 5,
  maxLatencyMs: 2000,
  minConfidence: 0.75,
  maxRiskFlags: 2,
};

function percentile95(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  return sorted[idx];
}

export function buildAnalytics(
  events: TraceEvent[],
  customThresholds?: AnalyticsThresholds
): AnalyticsSummary {
  const thresholds = {
    maxErrorRate: customThresholds?.maxErrorRate ?? DEFAULT_THRESHOLDS.maxErrorRate,
    maxLatencyMs: customThresholds?.maxLatencyMs ?? DEFAULT_THRESHOLDS.maxLatencyMs,
    minConfidence: customThresholds?.minConfidence ?? DEFAULT_THRESHOLDS.minConfidence,
    maxRiskFlags: customThresholds?.maxRiskFlags ?? DEFAULT_THRESHOLDS.maxRiskFlags,
  };

  const total = events.length;
  const errorCount = events.filter(
    (e) => e.severity === "error" || e.severity === "critical" || e.category === "error"
  ).length;
  const errorRate = total > 0 ? Number(((errorCount / total) * 100).toFixed(2)) : null;

  const oversightCount = events.filter(
    (e) => Boolean(e.human_action) || e.category === "human_oversight"
  ).length;
  const overrideCount = events.filter(
    (e) => e.human_action === "override" || e.category === "override"
  ).length;
  const stopCount = events.filter(
    (e) => e.human_action === "stop" || e.human_action === "halt"
  ).length;
  const riskFlagCount = events.filter((e) => Boolean(e.risk_flag)).length;
  const securityEventCount = events.filter((e) => e.category === "security").length;

  const severityDistribution: Record<string, number> = {};
  const metricValues = new Map<string, number[]>();
  const timelineBuckets = new Map<string, { count: number; errors: number; risks: number }>();
  const byVersion = new Map<string, TraceEvent[]>();

  for (const ev of events) {
    severityDistribution[ev.severity] = (severityDistribution[ev.severity] ?? 0) + 1;

    for (const [k, v] of Object.entries(ev.metrics)) {
      const list = metricValues.get(k) ?? [];
      list.push(v);
      metricValues.set(k, list);
    }

    const bucket =
      ev.timestamp_status === "valid" && ev.timestamp
        ? ev.timestamp.slice(0, 13) + ":00Z" // hourly UTC bucket
        : "un-timestamped";
    const tEntry = timelineBuckets.get(bucket) ?? { count: 0, errors: 0, risks: 0 };
    tEntry.count += 1;
    if (ev.severity === "error" || ev.severity === "critical" || ev.category === "error") {
      tEntry.errors += 1;
    }
    if (ev.risk_flag) tEntry.risks += 1;
    timelineBuckets.set(bucket, tEntry);

    const ver = ev.model_version ?? "unspecified";
    const vList = byVersion.get(ver) ?? [];
    vList.push(ev);
    byVersion.set(ver, vList);
  }

  const metricsStats: AnalyticsSummary["metrics_stats"] = {};
  for (const [k, vals] of metricValues.entries()) {
    const sum = vals.reduce((a, b) => a + b, 0);
    metricsStats[k] = {
      count: vals.length,
      mean: Number((sum / vals.length).toFixed(4)),
      min: Number(Math.min(...vals).toFixed(4)),
      max: Number(Math.max(...vals).toFixed(4)),
      p95: Number(percentile95(vals).toFixed(4)),
    };
  }

  const timeline = Array.from(timelineBuckets.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([bucket, data]) => ({ bucket, ...data }));

  const modelVersions = Array.from(byVersion.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([version, list]) => {
      const avg = (key: string): number | null => {
        const vals = list.map((e) => e.metrics[key]).filter((n): n is number => typeof n === "number");
        if (vals.length === 0) return null;
        return Number((vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(4));
      };
      return {
        version,
        event_count: list.length,
        error_count: list.filter(
          (e) => e.severity === "error" || e.severity === "critical" || e.category === "error"
        ).length,
        risk_flags: list.filter((e) => Boolean(e.risk_flag)).length,
        oversight_actions: list.filter((e) => Boolean(e.human_action)).length,
        avg_latency_ms: avg("latency_ms"),
        avg_confidence: avg("confidence"),
        avg_accuracy: avg("accuracy"),
      };
    });

  const alerts: AnalyticsSummary["alerts"] = [];
  if (errorRate !== null && errorRate > thresholds.maxErrorRate) {
    alerts.push({
      alert_id: "ALT-ERR-RATE",
      severity: errorRate > thresholds.maxErrorRate * 2 ? "critical" : "warning",
      metric: "error_rate_pct",
      message: `Observed error rate (${errorRate}%) exceeded threshold (${thresholds.maxErrorRate}%).`,
      observed: errorRate,
      threshold: thresholds.maxErrorRate,
    });
  }
  if (metricsStats.latency_ms && metricsStats.latency_ms.p95 > thresholds.maxLatencyMs) {
    alerts.push({
      alert_id: "ALT-LAT-P95",
      severity: metricsStats.latency_ms.p95 > thresholds.maxLatencyMs * 2 ? "critical" : "warning",
      metric: "latency_ms_p95",
      message: `Observed p95 latency (${metricsStats.latency_ms.p95} ms) exceeded threshold (${thresholds.maxLatencyMs} ms).`,
      observed: metricsStats.latency_ms.p95,
      threshold: thresholds.maxLatencyMs,
    });
  }
  if (metricsStats.confidence && metricsStats.confidence.mean < thresholds.minConfidence) {
    alerts.push({
      alert_id: "ALT-CONF-MEAN",
      severity: "warning",
      metric: "confidence_mean",
      message: `Mean model confidence (${metricsStats.confidence.mean}) is below threshold (${thresholds.minConfidence}).`,
      observed: metricsStats.confidence.mean,
      threshold: thresholds.minConfidence,
    });
  }
  if (riskFlagCount > thresholds.maxRiskFlags) {
    alerts.push({
      alert_id: "ALT-RISK-FLAGS",
      severity: riskFlagCount > thresholds.maxRiskFlags * 2 ? "critical" : "warning",
      metric: "risk_flags",
      message: `Observed risk flags (${riskFlagCount}) exceeded threshold (${thresholds.maxRiskFlags}).`,
      observed: riskFlagCount,
      threshold: thresholds.maxRiskFlags,
    });
  }

  return {
    total_events: total,
    error_count: errorCount,
    error_rate: errorRate,
    oversight_count: oversightCount,
    override_count: overrideCount,
    stop_count: stopCount,
    risk_flag_count: riskFlagCount,
    security_event_count: securityEventCount,
    metrics_stats: metricsStats,
    timeline,
    severity_distribution: severityDistribution,
    model_versions: modelVersions,
    alerts,
    thresholds,
  };
}
