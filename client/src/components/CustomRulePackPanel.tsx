import React, { useMemo, useRef, useState } from "react";
import { FileDiff, Upload } from "lucide-react";
import type { TraceEvent } from "../../../src/techfile/models";
import {
  diffRulePacks,
  evaluateCustomRulePack,
  validateRulePack,
  type CustomRulePack,
} from "../../../src/techfile/rulePacks";

interface CustomRulePackPanelProps {
  events: TraceEvent[];
}

export function CustomRulePackPanel({ events }: CustomRulePackPanelProps) {
  const [activePack, setActivePack] = useState<CustomRulePack | null>(null);
  const [comparePack, setComparePack] = useState<CustomRulePack | null>(null);
  const [packError, setPackError] = useState<string | null>(null);
  const baseInputRef = useRef<HTMLInputElement | null>(null);
  const diffInputRef = useRef<HTMLInputElement | null>(null);

  const loadPackFile = async (file: File, target: "active" | "compare") => {
    setPackError(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const checked = validateRulePack(parsed);
      if (!checked.ok) {
        setPackError(checked.error);
        return;
      }
      if (target === "active") {
        setActivePack(checked.pack);
      } else {
        setComparePack(checked.pack);
      }
    } catch {
      setPackError("Selected rule pack file is not valid JSON.");
    }
  };

  const evaluation = useMemo(
    () => (activePack ? evaluateCustomRulePack(events, activePack) : null),
    [events, activePack]
  );

  const diffReport = useMemo(
    () => (activePack && comparePack ? diffRulePacks(activePack, comparePack) : null),
    [activePack, comparePack]
  );

  return (
    <section className="space-y-4 border-t border-cd-border pt-8">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-cd-border pb-3">
        <div>
          <h2 className="inline-flex items-center gap-2 font-heading text-2xl font-semibold text-cd-ivory">
            <FileDiff className="h-4 w-4 text-cd-gold" strokeWidth={1.6} />
            Custom Regulatory Rule Packs
          </h2>
          <p className="mt-0.5 text-xs text-cd-platinum">
            Import a validated JSON rule pack to match domain-specific controls (safe keyword and
            category matching) and diff changes across policy versions.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => baseInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-md border border-cd-border bg-cd-elevated px-3 py-1.5 text-xs font-medium text-cd-silver hover:border-cd-gold"
          >
            <Upload className="h-3.5 w-3.5 text-cd-gold" />
            Import Rule Pack JSON
          </button>
          <input
            ref={baseInputRef}
            type="file"
            accept=".json"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void loadPackFile(f, "active");
              e.target.value = "";
            }}
            className="hidden"
          />

          {activePack && (
            <>
              <button
                type="button"
                onClick={() => diffInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-md border border-cd-border bg-cd-surface px-3 py-1.5 text-xs font-medium text-cd-silver hover:border-cd-gold"
              >
                <FileDiff className="h-3.5 w-3.5 text-cd-gold" />
                Compare Version JSON
              </button>
              <input
                ref={diffInputRef}
                type="file"
                accept=".json"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void loadPackFile(f, "compare");
                  e.target.value = "";
                }}
                className="hidden"
              />
            </>
          )}
        </div>
      </div>

      {packError && (
        <div
          role="alert"
          className="rounded-md border border-red-300 bg-red-50 px-3.5 py-2 text-xs text-red-800 dark:border-red-800/60 dark:bg-red-950/40 dark:text-red-200"
        >
          {packError}
        </div>
      )}

      {!activePack ? (
        <p className="text-xs text-cd-platinum">
          No custom rule pack loaded. Built-in EU AI Act (Articles 9–15 &amp; Annex IV) mapping and
          framework traceability remain active.
        </p>
      ) : (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-cd-ivory">
              <strong>{activePack.name}</strong>{" "}
              <span className="font-mono text-cd-gold">v{activePack.version}</span> ({activePack.rules.length} rules)
            </span>
            {evaluation && (
              <span className="font-mono tabular-nums text-cd-platinum">
                {evaluation.total_rule_hits} match(es) across {evaluation.total_events_evaluated} events
              </span>
            )}
          </div>

          {evaluation && (
            <div className="overflow-x-auto border-t border-b border-cd-border">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-cd-border text-cd-gold">
                  <tr>
                    <th className="py-2 pr-4 font-semibold">Rule ID</th>
                    <th className="py-2 pr-4 font-semibold">Title</th>
                    <th className="py-2 pr-4 font-semibold">Reference</th>
                    <th className="py-2 pr-4 font-semibold">Severity</th>
                    <th className="py-2 text-right font-semibold">Hits</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cd-border">
                  {evaluation.results.map((r) => (
                    <tr key={r.rule_id}>
                      <td className="py-2 pr-4 font-mono text-cd-ivory">{r.rule_id}</td>
                      <td className="py-2 pr-4 text-cd-silver">{r.title}</td>
                      <td className="py-2 pr-4 text-cd-platinum">{r.article_ref}</td>
                      <td className="py-2 pr-4 font-mono text-cd-gold">{r.severity}</td>
                      <td className="py-2 text-right font-mono tabular-nums text-cd-ivory">
                        {r.matched_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {diffReport && (
            <div className="space-y-2 rounded-md border border-cd-border bg-cd-surface/40 p-4 text-xs">
              <div className="font-semibold text-cd-gold">
                Version Diff: v{diffReport.base_pack.version} → v{diffReport.next_pack.version} ({diffReport.summary})
              </div>
              {diffReport.added.length > 0 && (
                <div className="text-emerald-600 dark:text-emerald-400">
                  Added: {diffReport.added.map((r) => r.rule_id).join(", ")}
                </div>
              )}
              {diffReport.removed.length > 0 && (
                <div className="text-red-500 dark:text-red-400">
                  Removed: {diffReport.removed.map((r) => r.rule_id).join(", ")}
                </div>
              )}
              {diffReport.modified.length > 0 && (
                <ul className="space-y-1 text-cd-silver">
                  {diffReport.modified.map((m) => (
                    <li key={m.rule_id} className="font-mono">
                      ~ {m.rule_id}: changed [{m.changes.join(", ")}]
                    </li>
                  ))}
                </ul>
              )}
              {diffReport.added.length === 0 &&
                diffReport.removed.length === 0 &&
                diffReport.modified.length === 0 && (
                  <div className="text-cd-platinum">No rule differences detected.</div>
                )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
