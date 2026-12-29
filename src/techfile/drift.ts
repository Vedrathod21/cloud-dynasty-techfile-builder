/**
 * Cross-batch historical drift comparison engine (pure TS, browser- and Node-safe).
 * Compares two TechnicalFile / batch snapshots across coverage, risk flags,
 * quality, and runtime telemetry metrics without fabricating missing values.
 */

import type { TechnicalFile } from "./models";

export interface BatchMetricsSnapshot {
  label: string;
  file_id?: string;
  system_version?: string;
  generated_at?: string;
  total_events: number;
  error_count: number;
  error_rate_pct: number | null;
  risk_flags: number;
  oversight_actions: number;
  evidence_items: number;
  avg_section_completeness_pct: number | null;
  open_gaps: number;
  addressed_gaps: number;
  avg_latency_ms: number | null;
  avg_confidence: number | null;
  model_versions: string[];
}

export interface MetricDelta {
  metric: string;
  label: string;
  baseline: number | null;
  candidate: number | null;
  delta: number | null;
  status: "improved" | "regressed" | "stable" | "unavailable";
  note?: string;
}

export interface DriftAlert {
  severity: "info" | "warning" | "critical";
  metric: string;
  message: string;
}

export interface DriftComparisonReport {
  baseline: BatchMetricsSnapshot;
  candidate: BatchMetricsSnapshot;
  deltas: MetricDelta[];
  models_added: string[];
  models_removed: string[];
  alerts: DriftAlert[];
  overall_status: "improved" | "regressed" | "stable";
}

function asFiniteNumber(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function extractSnapshotFromTechnicalFile(
  tf: TechnicalFile,
  labelOverride?: string
): BatchMetricsSnapshot {
  const ep = tf.evidence_packet;
  const stats = (ep?.summary_stats ?? {}) as Record<string, unknown>;
  const totalEvents = asFiniteNumber(stats.total_events) ?? 0;
  const categories =
    stats.categories && typeof stats.categories === "object" && !Array.isArray(stats.categories)
      ? (stats.categories as Record<string, unknown>)
      : {};
  const errorCount =
    asFiniteNumber(stats.error_count) ??
    asFiniteNumber(stats.errors) ??
    asFiniteNumber(categories.error) ??
    0;
  const riskFlags = asFiniteNumber(stats.risk_flags) ?? 0;
  const oversightActions = asFiniteNumber(stats.oversight_actions) ?? 0;

  let avgCompleteness: number | null = null;
  let openGaps = 0;
  let addressedGaps = 0;
  if (Array.isArray(tf.sections) && tf.sections.length > 0) {
    const sum = tf.sections.reduce((acc, s) => acc + (asFiniteNumber(s.completeness) ?? 0), 0);
    avgCompleteness = round2((sum / tf.sections.length) * 100);
    for (const s of tf.sections) {
      const addr = new Set(s.addressed_gaps ?? []);
      for (const g of s.gaps ?? []) {
        if (addr.has(g)) addressedGaps += 1;
        else openGaps += 1;
      }
    }
  }

  const rawModels = Array.isArray(stats.unique_model_versions)
    ? stats.unique_model_versions
    : Array.isArray(stats.model_versions)
    ? stats.model_versions
    : [];
  const models = rawModels.filter(
    (m): m is string => typeof m === "string" && m.trim().length > 0
  );

  return {
    label: labelOverride?.trim() || `${tf.system_name} (${tf.file_id})`,
    file_id: tf.file_id,
    system_version: tf.system_version,
    generated_at: tf.generated_at,
    total_events: totalEvents,
    error_count: errorCount,
    error_rate_pct: totalEvents > 0 ? round2((errorCount / totalEvents) * 100) : null,
    risk_flags: riskFlags,
    oversight_actions: oversightActions,
    evidence_items: ep?.items?.length ?? 0,
    avg_section_completeness_pct: avgCompleteness,
    open_gaps: openGaps,
    addressed_gaps: addressedGaps,
    avg_latency_ms: asFiniteNumber(stats.avg_latency_ms),
    avg_confidence: asFiniteNumber(stats.avg_confidence),
    model_versions: Array.from(new Set(models)).sort(),
  };
}

function buildDelta(
  metric: string,
  label: string,
  baseline: number | null,
  candidate: number | null,
  direction: "higher_better" | "lower_better" | "neutral",
  tolerance = 0
): MetricDelta {
  if (baseline === null || candidate === null) {
    return { metric, label, baseline, candidate, delta: null, status: "unavailable" };
  }
  const delta = round2(candidate - baseline);
  if (Math.abs(delta) <= tolerance || direction === "neutral") {
    return { metric, label, baseline, candidate, delta, status: "stable" };
  }
  const isPositive = delta > 0;
  const improved = direction === "higher_better" ? isPositive : !isPositive;
  return {
    metric,
    label,
    baseline,
    candidate,
    delta,
    status: improved ? "improved" : "regressed",
  };
}

export function compareBatchSnapshots(
  baseline: BatchMetricsSnapshot,
  candidate: BatchMetricsSnapshot
): DriftComparisonReport {
  const deltas: MetricDelta[] = [
    buildDelta("total_events", "Total events", baseline.total_events, candidate.total_events, "neutral"),
    buildDelta("evidence_items", "Evidence items", baseline.evidence_items, candidate.evidence_items, "higher_better"),
    buildDelta("error_rate_pct", "Error rate (%)", baseline.error_rate_pct, candidate.error_rate_pct, "lower_better", 0.5),
    buildDelta("risk_flags", "Risk flags", baseline.risk_flags, candidate.risk_flags, "lower_better"),
    buildDelta("oversight_actions", "Oversight actions", baseline.oversight_actions, candidate.oversight_actions, "neutral"),
    buildDelta(
      "avg_section_completeness_pct",
      "Avg Annex IV coverage (%)",
      baseline.avg_section_completeness_pct,
      candidate.avg_section_completeness_pct,
      "higher_better",
      0.5
    ),
    buildDelta("open_gaps", "Open documentation gaps", baseline.open_gaps, candidate.open_gaps, "lower_better"),
    buildDelta("avg_latency_ms", "Avg latency (ms)", baseline.avg_latency_ms, candidate.avg_latency_ms, "lower_better", 15),
    buildDelta("avg_confidence", "Avg confidence", baseline.avg_confidence, candidate.avg_confidence, "higher_better", 0.01),
  ];

  const baseModels = new Set(baseline.model_versions);
  const candModels = new Set(candidate.model_versions);
  const modelsAdded = candidate.model_versions.filter((m) => !baseModels.has(m));
  const modelsRemoved = baseline.model_versions.filter((m) => !candModels.has(m));

  const alerts: DriftAlert[] = [];
  const errDelta = deltas.find((d) => d.metric === "error_rate_pct");
  if (errDelta?.status === "regressed" && errDelta.delta !== null) {
    alerts.push({
      severity: errDelta.delta >= 5 ? "critical" : "warning",
      metric: "error_rate_pct",
      message: `Error rate increased by +${errDelta.delta}% (${errDelta.baseline}% → ${errDelta.candidate}%).`,
    });
  }
  const riskDelta = deltas.find((d) => d.metric === "risk_flags");
  if (riskDelta?.status === "regressed" && riskDelta.delta !== null) {
    alerts.push({
      severity: riskDelta.delta >= 3 ? "critical" : "warning",
      metric: "risk_flags",
      message: `Risk flags increased by +${riskDelta.delta} (${riskDelta.baseline} → ${riskDelta.candidate}).`,
    });
  }
  const gapDelta = deltas.find((d) => d.metric === "open_gaps");
  if (gapDelta?.status === "regressed" && gapDelta.delta !== null) {
    alerts.push({
      severity: "warning",
      metric: "open_gaps",
      message: `Open Annex IV documentation gaps rose by +${gapDelta.delta}.`,
    });
  }
  const latDelta = deltas.find((d) => d.metric === "avg_latency_ms");
  if (latDelta?.status === "regressed" && latDelta.delta !== null) {
    alerts.push({
      severity: "warning",
      metric: "avg_latency_ms",
      message: `Average latency increased by +${latDelta.delta} ms.`,
    });
  }
  const confDelta = deltas.find((d) => d.metric === "avg_confidence");
  if (confDelta?.status === "regressed" && confDelta.delta !== null) {
    alerts.push({
      severity: "warning",
      metric: "avg_confidence",
      message: `Average confidence decreased by ${confDelta.delta}.`,
    });
  }
  if (modelsAdded.length > 0 || modelsRemoved.length > 0) {
    alerts.push({
      severity: "info",
      metric: "model_versions",
      message: `Model set changed (added: ${modelsAdded.join(", ") || "none"}; removed: ${modelsRemoved.join(", ") || "none"}).`,
    });
  }

  const regressedCount = deltas.filter((d) => d.status === "regressed").length;
  const improvedCount = deltas.filter((d) => d.status === "improved").length;
  const overallStatus =
    regressedCount > improvedCount
      ? "regressed"
      : improvedCount > regressedCount
      ? "improved"
      : "stable";

  return {
    baseline,
    candidate,
    deltas,
    models_added: modelsAdded,
    models_removed: modelsRemoved,
    alerts,
    overall_status: overallStatus,
  };
}
