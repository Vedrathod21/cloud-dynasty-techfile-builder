import React, { useMemo, useState } from "react";
import { AlertTriangle, GitCompare } from "lucide-react";
import type { TechnicalFile } from "../../../src/techfile/models";
import {
  compareBatchSnapshots,
  extractSnapshotFromTechnicalFile,
} from "../../../src/techfile/drift";
import type { LocalSystemWorkspace } from "../workspaceStore";

interface DriftComparisonPanelProps {
  currentTechnicalFile: TechnicalFile;
  workspaces: LocalSystemWorkspace[];
}

export function DriftComparisonPanel({
  currentTechnicalFile,
  workspaces,
}: DriftComparisonPanelProps) {
  const candidates = useMemo(
    () => workspaces.filter((w) => w.technicalFile !== null),
    [workspaces]
  );
  const [baselineId, setBaselineId] = useState<string>(candidates[0]?.id ?? "");

  const selectedBaseline =
    candidates.find((w) => w.id === baselineId) ?? candidates[0] ?? null;

  const comparison = useMemo(() => {
    if (!selectedBaseline?.technicalFile) return null;
    const baseSnap = extractSnapshotFromTechnicalFile(
      selectedBaseline.technicalFile,
      `${selectedBaseline.systemName} v${selectedBaseline.systemVersion}`
    );
    const candSnap = extractSnapshotFromTechnicalFile(
      currentTechnicalFile,
      `Active: ${currentTechnicalFile.system_name} v${currentTechnicalFile.system_version}`
    );
    return compareBatchSnapshots(baseSnap, candSnap);
  }, [currentTechnicalFile, selectedBaseline]);

  return (
    <section className="space-y-4 border-t border-cd-border pt-10">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="inline-flex items-center gap-2 font-heading text-2xl font-semibold text-cd-ivory">
            <GitCompare className="h-4 w-4 text-cd-gold" strokeWidth={1.6} />
            Cross-Batch Historical Drift Comparison
          </h2>
          <p className="mt-0.5 text-xs text-cd-platinum">
            Compare the active technical file snapshot against any saved local workspace to detect
            regressions in error rate, risk flags, coverage, or model versions.
          </p>
        </div>

        {candidates.length > 0 && (
          <label className="text-xs text-cd-platinum">
            Baseline workspace
            <select
              value={selectedBaseline?.id ?? ""}
              onChange={(e) => setBaselineId(e.target.value)}
              className="ml-2 rounded border border-cd-border bg-cd-surface px-2.5 py-1.5 text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
            >
              {candidates.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.systemName} v{w.systemVersion} ({w.updatedAt.slice(0, 10)})
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      {!comparison ? (
        <div className="rounded-md border border-cd-border bg-cd-surface/40 px-4 py-5 text-xs text-cd-platinum">
          Save at least one local workspace from the Overview tab to enable cross-batch drift
          comparison against the active trace run.
        </div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-cd-silver">
              Overall status:{" "}
              <strong
                className={
                  comparison.overall_status === "regressed"
                    ? "text-red-500 dark:text-red-400"
                    : comparison.overall_status === "improved"
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-cd-gold"
                }
              >
                {comparison.overall_status.toUpperCase()}
              </strong>
            </span>
            <span className="font-mono text-cd-platinum tabular-nums">
              {comparison.baseline.label} → {comparison.candidate.label}
            </span>
          </div>

          {comparison.alerts.length > 0 && (
            <ul className="space-y-1.5 rounded-md border border-cd-border bg-cd-surface/50 px-4 py-3 text-xs">
              {comparison.alerts.map((alert, i) => (
                <li key={i} className="flex items-start gap-2 text-cd-silver">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cd-gold" />
                  <span>{alert.message}</span>
                </li>
              ))}
            </ul>
          )}

          <div className="overflow-x-auto border-t border-b border-cd-border">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-cd-border text-cd-gold">
                <tr>
                  <th className="py-2 pr-4 font-semibold">Metric</th>
                  <th className="py-2 pr-4 text-right font-semibold">Baseline</th>
                  <th className="py-2 pr-4 text-right font-semibold">Active</th>
                  <th className="py-2 pr-4 text-right font-semibold">Delta</th>
                  <th className="py-2 text-right font-semibold">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cd-border font-mono tabular-nums">
                {comparison.deltas
                  .filter((d) => d.status !== "unavailable")
                  .map((d) => (
                    <tr key={d.metric}>
                      <td className="py-2 pr-4 font-sans text-cd-ivory">{d.label}</td>
                      <td className="py-2 pr-4 text-right text-cd-platinum">{d.baseline}</td>
                      <td className="py-2 pr-4 text-right text-cd-silver">{d.candidate}</td>
                      <td className="py-2 pr-4 text-right text-cd-silver">
                        {d.delta !== null && d.delta > 0 ? `+${d.delta}` : d.delta}
                      </td>
                      <td
                        className={`py-2 text-right ${
                          d.status === "regressed"
                            ? "text-red-500 dark:text-red-400"
                            : d.status === "improved"
                            ? "text-emerald-600 dark:text-emerald-400"
                            : "text-cd-platinum"
                        }`}
                      >
                        {d.status}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
