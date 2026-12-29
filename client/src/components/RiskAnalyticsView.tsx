import React, { useEffect, useState } from "react";
import { AlertTriangle, Plus } from "lucide-react";
import type {
  AnalyticsSummary,
  RiskItem,
  RiskSeverityLevel,
  TechnicalFile,
} from "../../../src/techfile/models";
import type { LocalSystemWorkspace } from "../workspaceStore";
import { DriftComparisonPanel } from "./DriftComparisonPanel";

interface AlertThresholds {
  maxErrorRate: number;
  maxLatencyMs: number;
  minConfidence: number;
  maxRiskFlags: number;
}

interface RiskAnalyticsViewProps {
  technicalFile: TechnicalFile;
  workspaces: LocalSystemWorkspace[];
  risks: RiskItem[];
  analytics: AnalyticsSummary;
  thresholds: AlertThresholds;
  applyingThresholds?: boolean;
  onUpdateRisk: (riskId: string, updates: Partial<RiskItem>, note: string) => void;
  onAddRisk: (title: string, category: string, probability: number, impact: number) => void;
  onApplyThresholds: (next: AlertThresholds) => void;
}

function severityFromScore(score: number): RiskSeverityLevel {
  if (score >= 16) return "critical";
  if (score >= 10) return "high";
  if (score >= 5) return "medium";
  return "low";
}

export function RiskAnalyticsView({
  technicalFile,
  workspaces,
  risks,
  analytics,
  thresholds,
  applyingThresholds = false,
  onUpdateRisk,
  onAddRisk,
  onApplyThresholds,
}: RiskAnalyticsViewProps) {
  const [selectedRiskId, setSelectedRiskId] = useState(risks[0]?.risk_id ?? "");
  const [newTitle, setNewTitle] = useState("");
  const [newProb, setNewProb] = useState(3);
  const [newImpact, setNewImpact] = useState(3);
  const [draftThresholds, setDraftThresholds] = useState<AlertThresholds>(thresholds);

  useEffect(() => {
    setDraftThresholds(thresholds);
  }, [thresholds]);

  const selectedRisk = risks.find((r) => r.risk_id === selectedRiskId) ?? risks[0] ?? null;

  const matrixCounts = new Map<string, number>();
  for (const r of risks) {
    const k = `${r.probability}-${r.impact}`;
    matrixCounts.set(k, (matrixCounts.get(k) ?? 0) + 1);
  }

  const maxBucketCount = Math.max(1, ...analytics.timeline.map((b) => b.count));

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    const title = newTitle.trim();
    if (!title) return;
    onAddRisk(title, "manual_review", newProb, newImpact);
    setNewTitle("");
  };

  const handleResidualChange = (field: "prob" | "imp", rawValue: string) => {
    if (!selectedRisk) return;
    if (rawValue === "") {
      onUpdateRisk(
        selectedRisk.risk_id,
        {
          residual_probability: null,
          residual_impact: null,
          residual_score: null,
        },
        "Cleared residual risk assessment (unset)"
      );
      return;
    }
    const parsed = Math.min(5, Math.max(1, Number(rawValue)));
    const nextProb = field === "prob" ? parsed : selectedRisk.residual_probability ?? parsed;
    const nextImp = field === "imp" ? parsed : selectedRisk.residual_impact ?? parsed;
    const nextScore = nextProb * nextImp;
    onUpdateRisk(
      selectedRisk.risk_id,
      {
        residual_probability: nextProb,
        residual_impact: nextImp,
        residual_score: nextScore,
      },
      `Set residual risk to P${nextProb} × I${nextImp} = ${nextScore} (${severityFromScore(nextScore)})`
    );
  };

  const handleSubmitThresholds = (e: React.FormEvent) => {
    e.preventDefault();
    onApplyThresholds({
      maxErrorRate: Math.min(100, Math.max(0, Number(draftThresholds.maxErrorRate) || 0)),
      maxLatencyMs: Math.min(600_000, Math.max(1, Number(draftThresholds.maxLatencyMs) || 1)),
      minConfidence: Math.min(1, Math.max(0, Number(draftThresholds.minConfidence) || 0)),
      maxRiskFlags: Math.min(10_000, Math.max(0, Math.floor(Number(draftThresholds.maxRiskFlags) || 0))),
    });
  };

  return (
    <div className="cd-reveal space-y-12">
      {/* Header */}
      <div className="border-b border-cd-border pb-5">
        <div className="font-mono text-[11px] tracking-[0.18em] text-cd-gold uppercase">
          03 · The Empire · Governance
        </div>
        <h1 className="mt-1.5 font-heading text-3xl font-semibold tracking-tight text-cd-ivory sm:text-4xl">
          Risk Register &amp; Runtime Analytics
        </h1>
        <p className="mt-1.5 text-sm text-cd-platinum">
          Evidence-backed risk management (Article 9) and factual telemetry monitoring across model
          versions. Residual risks and mitigations require explicit human input.
        </p>
      </div>

      {/* Active Threshold Alerts */}
      {analytics.alerts.length > 0 && (
        <section className="space-y-2 border-b border-cd-border pb-6">
          <h2 className="text-sm font-semibold text-cd-gold">Active threshold alerts</h2>
          <ul className="divide-y divide-cd-border">
            {analytics.alerts.map((alert) => (
              <li
                key={alert.alert_id}
                className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
              >
                <span className="inline-flex items-center gap-2 text-cd-ivory">
                  <AlertTriangle className="h-3.5 w-3.5 text-cd-gold" />
                  {alert.message}
                </span>
                <span className="font-mono text-cd-platinum tabular-nums">
                  {alert.severity} · observed {alert.observed} / max {alert.threshold}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* Risk Matrix & Register Split */}
      <section className="grid grid-cols-1 gap-10 lg:grid-cols-12">
        <div className="space-y-6 lg:col-span-5">
          <div>
            <h2 className="font-heading text-2xl font-semibold text-cd-ivory">5×5 Risk Matrix</h2>
            <p className="mt-0.5 text-xs text-cd-platinum">
              Rows: probability (5 high → 1 low) · Columns: impact (1 → 5)
            </p>
            <div className="mt-4 grid grid-cols-5 gap-1">
              {[5, 4, 3, 2, 1].map((prob) =>
                [1, 2, 3, 4, 5].map((imp) => {
                  const score = prob * imp;
                  const count = matrixCounts.get(`${prob}-${imp}`) ?? 0;
                  const bg =
                    score >= 16
                      ? "bg-red-100 border-red-400 dark:bg-[#6B2D2D]/60 dark:border-[#9B4545]"
                      : score >= 10
                      ? "bg-amber-100 border-amber-500/70 dark:bg-[#705324]/50 dark:border-cd-gold/60"
                      : score >= 5
                      ? "bg-sky-100 border-sky-400/70 dark:bg-[#1C2A44] dark:border-[#315D91]/60"
                      : "bg-cd-surface border-cd-border";
                  return (
                    <div
                      key={`${prob}-${imp}`}
                      className={`flex h-12 flex-col items-center justify-center rounded-sm border text-[11px] font-mono tabular-nums ${bg}`}
                      title={`P${prob} × I${imp} = ${score} (${severityFromScore(score)})`}
                    >
                      <span className="text-cd-platinum">{score}</span>
                      {count > 0 && (
                        <span className="font-semibold text-cd-ivory">{count} risk</span>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Add manual risk */}
          <form onSubmit={handleCreate} className="space-y-3 border-t border-cd-border pt-5">
            <h3 className="text-xs font-semibold text-cd-gold">Log manual risk item</h3>
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Describe foreseeable risk..."
              className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-2 text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
            />
            <div className="flex items-center gap-3">
              <label className="text-xs text-cd-platinum">
                P
                <select
                  value={newProb}
                  onChange={(e) => setNewProb(Number(e.target.value))}
                  className="ml-1.5 rounded border border-cd-border bg-cd-surface px-2 py-1 text-xs text-cd-ivory"
                >
                  {[1, 2, 3, 4, 5].map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-xs text-cd-platinum">
                I
                <select
                  value={newImpact}
                  onChange={(e) => setNewImpact(Number(e.target.value))}
                  className="ml-1.5 rounded border border-cd-border bg-cd-surface px-2 py-1 text-xs text-cd-ivory"
                >
                  {[1, 2, 3, 4, 5].map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </select>
              </label>
              <button
                type="submit"
                className="ml-auto inline-flex items-center gap-1 rounded-md border border-cd-border bg-cd-elevated px-3 py-1.5 text-xs font-medium text-cd-ivory hover:border-cd-gold"
              >
                <Plus className="h-3.5 w-3.5 text-cd-gold" />
                Add Risk
              </button>
            </div>
          </form>
        </div>

        {/* Right: Register List & Editor */}
        <div className="space-y-6 lg:col-span-7">
          <div className="divide-y divide-cd-border border-t border-b border-cd-border">
            {risks.length === 0 ? (
              <div className="py-10 text-center text-sm text-cd-platinum">
                No risk signals observed in the current trace batch.
              </div>
            ) : (
              risks.map((risk) => (
                <button
                  key={risk.risk_id}
                  type="button"
                  onClick={() => setSelectedRiskId(risk.risk_id)}
                  className={`flex w-full items-center justify-between gap-4 px-3 py-3 text-left transition-colors ${
                    selectedRisk?.risk_id === risk.risk_id
                      ? "bg-cd-surface"
                      : "hover:bg-cd-surface/60"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium text-cd-ivory">{risk.title}</div>
                    <div className="mt-0.5 font-mono text-[11px] tabular-nums text-cd-platinum">
                      {risk.risk_id} · {risk.status} · owner: {risk.owner} · review:{" "}
                      {risk.review_date}
                    </div>
                  </div>
                  <div className="shrink-0 text-right font-mono text-xs tabular-nums">
                    <div className="font-semibold text-cd-gold">
                      {risk.inherent_score} ({risk.severity})
                    </div>
                    <div className="text-[11px] text-cd-platinum">
                      {risk.residual_score !== null ? `res: ${risk.residual_score}` : "res: unset"}
                    </div>
                  </div>
                </button>
              ))
            )}
          </div>

          {selectedRisk && (
            <div className="space-y-5">
              <div className="text-xs text-cd-platinum">{selectedRisk.rationale}</div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs text-cd-platinum">Owner</label>
                  <input
                    type="text"
                    value={selectedRisk.owner}
                    onChange={(e) =>
                      onUpdateRisk(selectedRisk.risk_id, { owner: e.target.value }, "Updated owner")
                    }
                    className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-1.5 text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-cd-platinum">Status</label>
                  <select
                    value={selectedRisk.status}
                    onChange={(e) =>
                      onUpdateRisk(
                        selectedRisk.risk_id,
                        { status: e.target.value as RiskItem["status"] },
                        `Status changed to ${e.target.value}`
                      )
                    }
                    className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-1.5 text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
                  >
                    <option value="open">open</option>
                    <option value="mitigating">mitigating</option>
                    <option value="accepted">accepted</option>
                    <option value="closed">closed</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-cd-platinum">Next review date</label>
                  <input
                    type="date"
                    value={selectedRisk.review_date}
                    onChange={(e) =>
                      onUpdateRisk(
                        selectedRisk.risk_id,
                        { review_date: e.target.value },
                        `Review date set to ${e.target.value}`
                      )
                    }
                    className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-1.5 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
                  />
                </div>
              </div>

              {/* Human-verified Residual Risk Entry */}
              <div className="border-t border-cd-border pt-4">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <span className="text-xs font-semibold text-cd-gold">
                    Residual risk assessment (human-verified only)
                  </span>
                  <span className="font-mono text-xs tabular-nums text-cd-silver">
                    {selectedRisk.residual_score != null
                      ? `Score: ${selectedRisk.residual_score} (${severityFromScore(
                          selectedRisk.residual_score
                        )})`
                      : "Unset — requires human review"}
                  </span>
                </div>
                <div className="mt-2.5 grid grid-cols-1 gap-4 sm:grid-cols-3">
                  <div>
                    <label
                      htmlFor="residual-prob"
                      className="mb-1 block text-xs text-cd-platinum"
                    >
                      Residual probability
                    </label>
                    <select
                      id="residual-prob"
                      value={selectedRisk.residual_probability ?? ""}
                      onChange={(e) => handleResidualChange("prob", e.target.value)}
                      className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-1.5 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
                    >
                      <option value="">Unset</option>
                      {[1, 2, 3, 4, 5].map((n) => (
                        <option key={n} value={n}>
                          {n}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label
                      htmlFor="residual-imp"
                      className="mb-1 block text-xs text-cd-platinum"
                    >
                      Residual impact
                    </label>
                    <select
                      id="residual-imp"
                      value={selectedRisk.residual_impact ?? ""}
                      onChange={(e) => handleResidualChange("imp", e.target.value)}
                      className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-1.5 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
                    >
                      <option value="">Unset</option>
                      {[1, 2, 3, 4, 5].map((n) => (
                        <option key={n} value={n}>
                          {n}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="flex items-end">
                    <button
                      type="button"
                      disabled={selectedRisk.residual_score === null}
                      onClick={() => handleResidualChange("prob", "")}
                      className="rounded-md border border-cd-border bg-cd-surface px-3 py-1.5 text-xs text-cd-silver transition-colors hover:border-cd-gold hover:text-cd-ivory disabled:opacity-40"
                    >
                      Clear residual
                    </button>
                  </div>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs text-cd-platinum">Mitigation plan</label>
                <textarea
                  rows={3}
                  value={selectedRisk.mitigation}
                  onChange={(e) =>
                    onUpdateRisk(
                      selectedRisk.risk_id,
                      { mitigation: e.target.value },
                      "Updated mitigation"
                    )
                  }
                  placeholder="Document verified mitigation measures, controls, or residual risk justification..."
                  className="w-full rounded-md border border-cd-border bg-cd-surface p-3 text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
                />
              </div>

              {selectedRisk.history.length > 0 && (
                <div className="border-t border-cd-border pt-4">
                  <h3 className="text-xs font-semibold text-cd-platinum">Change history</h3>
                  <ul className="mt-2 divide-y divide-cd-border text-[11px]">
                    {selectedRisk.history
                      .slice()
                      .reverse()
                      .slice(0, 6)
                      .map((entry, idx) => (
                        <li
                          key={`${entry.timestamp}-${idx}`}
                          className="flex flex-wrap items-baseline justify-between gap-2 py-1.5"
                        >
                          <span className="text-cd-silver">{entry.note}</span>
                          <span className="font-mono tabular-nums text-cd-platinum">
                            {entry.timestamp ? new Date(entry.timestamp).toLocaleString() : "—"}
                          </span>
                        </li>
                      ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Configurable Analytics Alert Thresholds */}
      <section className="border-t border-cd-border pt-8">
        <form
          onSubmit={handleSubmitThresholds}
          className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between"
        >
          <div>
            <h2 className="text-base font-semibold text-cd-ivory">Alert Thresholds</h2>
            <p className="mt-0.5 text-xs text-cd-platinum">
              Adjust monitoring limits and re-evaluate observed telemetry without modifying trace
              evidence.
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <label className="text-xs text-cd-platinum">
              Max error (%)
              <input
                type="number"
                min={0}
                max={100}
                step={0.5}
                value={draftThresholds.maxErrorRate}
                onChange={(e) =>
                  setDraftThresholds((p) => ({ ...p, maxErrorRate: Number(e.target.value) }))
                }
                className="mt-1 w-full rounded border border-cd-border bg-cd-surface px-2.5 py-1.5 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
              />
            </label>
            <label className="text-xs text-cd-platinum">
              Max p95 (ms)
              <input
                type="number"
                min={1}
                max={600000}
                step={50}
                value={draftThresholds.maxLatencyMs}
                onChange={(e) =>
                  setDraftThresholds((p) => ({ ...p, maxLatencyMs: Number(e.target.value) }))
                }
                className="mt-1 w-full rounded border border-cd-border bg-cd-surface px-2.5 py-1.5 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
              />
            </label>
            <label className="text-xs text-cd-platinum">
              Min conf (0–1)
              <input
                type="number"
                min={0}
                max={1}
                step={0.05}
                value={draftThresholds.minConfidence}
                onChange={(e) =>
                  setDraftThresholds((p) => ({ ...p, minConfidence: Number(e.target.value) }))
                }
                className="mt-1 w-full rounded border border-cd-border bg-cd-surface px-2.5 py-1.5 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
              />
            </label>
            <label className="text-xs text-cd-platinum">
              Max risk flags
              <input
                type="number"
                min={0}
                max={10000}
                step={1}
                value={draftThresholds.maxRiskFlags}
                onChange={(e) =>
                  setDraftThresholds((p) => ({ ...p, maxRiskFlags: Number(e.target.value) }))
                }
                className="mt-1 w-full rounded border border-cd-border bg-cd-surface px-2.5 py-1.5 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
              />
            </label>
            <div className="col-span-2 flex items-end sm:col-span-1">
              <button
                type="submit"
                disabled={applyingThresholds}
                className="w-full rounded-md border border-cd-border bg-cd-elevated px-3 py-1.5 text-xs font-medium text-cd-ivory whitespace-nowrap transition-colors hover:border-cd-gold disabled:opacity-50"
              >
                {applyingThresholds ? "Applying..." : "Apply"}
              </button>
            </div>
          </div>
        </form>
      </section>

      {/* Analytics: Timeline + Model Version Comparison */}
      <section className="grid grid-cols-1 gap-10 border-t border-cd-border pt-10 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <h2 className="font-heading text-2xl font-semibold text-cd-ivory">Event Volume Timeline</h2>
          <p className="mt-0.5 text-xs text-cd-platinum">
            Hourly UTC buckets from valid event timestamps.
          </p>
          <div className="mt-4 space-y-2.5">
            {analytics.timeline.length === 0 ? (
              <div className="text-xs text-cd-platinum">No events to plot.</div>
            ) : (
              analytics.timeline.map((b) => (
                <div key={b.bucket} className="space-y-1 text-xs">
                  <div className="flex justify-between font-mono tabular-nums text-cd-platinum">
                    <span>{b.bucket}</span>
                    <span>
                      {b.count} evt
                      {b.errors > 0 ? ` · ${b.errors} err` : ""}
                      {b.risks > 0 ? ` · ${b.risks} risk` : ""}
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-sm bg-cd-elevated">
                    <div
                      className="h-full bg-cd-gold"
                      style={{
                        width: `${Math.max(4, Math.round((b.count / maxBucketCount) * 100))}%`,
                      }}
                    />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-7">
          <h2 className="font-heading text-2xl font-semibold text-cd-ivory">Model Version Comparison</h2>
          <p className="mt-0.5 text-xs text-cd-platinum">
            Computed strictly from observed trace telemetry (— means metric not present).
          </p>
          <div className="mt-4 overflow-x-auto border-t border-b border-cd-border">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-cd-border text-cd-gold">
                <tr>
                  <th className="py-2.5 pr-4 font-semibold">Version</th>
                  <th className="py-2.5 pr-4 text-right font-semibold">Events</th>
                  <th className="py-2.5 pr-4 text-right font-semibold">Errors</th>
                  <th className="py-2.5 pr-4 text-right font-semibold">Risks</th>
                  <th className="py-2.5 pr-4 text-right font-semibold">Avg Latency</th>
                  <th className="py-2.5 pr-4 text-right font-semibold">Avg Conf</th>
                  <th className="py-2.5 text-right font-semibold">Avg Acc</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cd-border font-mono tabular-nums">
                {analytics.model_versions.map((mv) => (
                  <tr key={mv.version}>
                    <td className="py-2.5 pr-4 text-cd-ivory">{mv.version}</td>
                    <td className="py-2.5 pr-4 text-right text-cd-silver">{mv.event_count}</td>
                    <td className="py-2.5 pr-4 text-right text-cd-silver">{mv.error_count}</td>
                    <td className="py-2.5 pr-4 text-right text-cd-gold">{mv.risk_flags}</td>
                    <td className="py-2.5 pr-4 text-right text-cd-platinum">
                      {mv.avg_latency_ms !== null ? `${mv.avg_latency_ms} ms` : "—"}
                    </td>
                    <td className="py-2.5 pr-4 text-right text-cd-platinum">
                      {mv.avg_confidence !== null ? mv.avg_confidence : "—"}
                    </td>
                    <td className="py-2.5 text-right text-cd-platinum">
                      {mv.avg_accuracy !== null ? mv.avg_accuracy : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <DriftComparisonPanel currentTechnicalFile={technicalFile} workspaces={workspaces} />
    </div>
  );
}
