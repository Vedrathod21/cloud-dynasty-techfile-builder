import React, { useRef } from "react";
import { Upload, Play, ShieldCheck, AlertTriangle } from "lucide-react";
import type {
  IngestionReport,
  PolicyRuleDescriptor,
  TraceEvent,
} from "../../../src/techfile/models";
import type { TracePreset } from "../presets";
import { CustomRulePackPanel } from "./CustomRulePackPanel";

interface PipelineViewProps {
  systemName: string;
  systemVersion: string;
  provider: string;
  intendedPurpose: string;
  tracesText: string;
  formatHint: string;
  redactIdentifiers: boolean;
  loading: boolean;
  error: string | null;
  presets: TracePreset[];
  activePresetId: string;
  policyRules: PolicyRuleDescriptor[];
  ingestionReport: IngestionReport;
  events: TraceEvent[];
  onChangeMeta: (
    field: "systemName" | "systemVersion" | "provider" | "intendedPurpose",
    value: string
  ) => void;
  onChangeTraces: (value: string) => void;
  onChangeFormatHint: (value: string) => void;
  onToggleRedact: (value: boolean) => void;
  onSelectPreset: (presetId: string) => void;
  onUploadFile: (file: File) => void;
  onGenerate: () => void;
}

export function PipelineView({
  systemName,
  systemVersion,
  provider,
  intendedPurpose,
  tracesText,
  formatHint,
  redactIdentifiers,
  loading,
  error,
  presets,
  activePresetId,
  policyRules,
  ingestionReport,
  events,
  onChangeMeta,
  onChangeTraces,
  onChangeFormatHint,
  onToggleRedact,
  onSelectPreset,
  onUploadFile,
  onGenerate,
}: PipelineViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  return (
    <div className="cd-reveal space-y-12">
      <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
        {/* Left: Ingestion & System Declaration */}
        <section className="space-y-8 lg:col-span-6">
          <div className="border-b border-cd-border pb-4">
            <div className="font-mono text-[11px] tracking-[0.18em] text-cd-gold uppercase">
              04 · The Creation
            </div>
            <h1 className="mt-1.5 font-heading text-3xl font-semibold tracking-tight text-cd-ivory sm:text-4xl">
              Trace Ingestion &amp; System Declaration
            </h1>
            <p className="mt-1.5 text-sm text-cd-platinum">
              Upload JSON, JSONL, CSV, YAML, XML, raw log files, or ZIP archives to normalize
              runtime telemetry with full error &amp; duplicate reporting.
            </p>
          </div>

          <div className="space-y-4">
            <h2 className="text-sm font-semibold text-cd-gold">System metadata</h2>
            <div>
              <label htmlFor="sys-name" className="mb-1.5 block text-xs text-cd-platinum">
                System name
              </label>
              <input
                id="sys-name"
                type="text"
                value={systemName}
                onChange={(e) => onChangeMeta("systemName", e.target.value)}
                className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-2 text-sm text-cd-ivory focus:border-cd-gold focus:outline-none"
              />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label htmlFor="sys-version" className="mb-1.5 block text-xs text-cd-platinum">
                  Version
                </label>
                <input
                  id="sys-version"
                  type="text"
                  value={systemVersion}
                  onChange={(e) => onChangeMeta("systemVersion", e.target.value)}
                  className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-2 font-mono text-sm text-cd-ivory focus:border-cd-gold focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="sys-provider" className="mb-1.5 block text-xs text-cd-platinum">
                  Provider organization
                </label>
                <input
                  id="sys-provider"
                  type="text"
                  value={provider}
                  onChange={(e) => onChangeMeta("provider", e.target.value)}
                  className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-2 text-sm text-cd-ivory focus:border-cd-gold focus:outline-none"
                />
              </div>
            </div>
            <div>
              <label htmlFor="sys-purpose" className="mb-1.5 block text-xs text-cd-platinum">
                Intended purpose
              </label>
              <textarea
                id="sys-purpose"
                rows={2}
                value={intendedPurpose}
                onChange={(e) => onChangeMeta("intendedPurpose", e.target.value)}
                className="w-full rounded-md border border-cd-border bg-cd-surface px-3 py-2 text-sm leading-relaxed text-cd-ivory focus:border-cd-gold focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-3 border-t border-cd-border pt-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-cd-gold">Runtime traces input</h2>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Format detection"
                  value={formatHint}
                  onChange={(e) => onChangeFormatHint(e.target.value)}
                  className="rounded-md border border-cd-border bg-cd-surface px-2 py-1.5 text-xs text-cd-silver focus:border-cd-gold focus:outline-none"
                >
                  <option value="">Auto-detect</option>
                  <option value="jsonl">JSONL</option>
                  <option value="json">JSON</option>
                  <option value="csv">CSV</option>
                  <option value="yaml">YAML</option>
                  <option value="xml">XML</option>
                </select>
                <select
                  aria-label="Load sample dataset"
                  value={activePresetId}
                  onChange={(e) => onSelectPreset(e.target.value)}
                  className="rounded-md border border-cd-border bg-cd-surface px-2.5 py-1.5 text-xs text-cd-silver focus:border-cd-gold focus:outline-none"
                >
                  {presets.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-cd-border bg-cd-elevated px-3 py-1.5 text-xs font-medium text-cd-silver whitespace-nowrap transition-colors hover:border-cd-gold"
                >
                  <Upload className="h-3.5 w-3.5 text-cd-gold" />
                  Upload File / ZIP
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".jsonl,.json,.csv,.yaml,.yml,.xml,.log,.txt,.zip"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) onUploadFile(file);
                    e.target.value = "";
                  }}
                  className="hidden"
                />
              </div>
            </div>

            <textarea
              rows={13}
              value={tracesText}
              onChange={(e) => onChangeTraces(e.target.value)}
              placeholder="Paste JSON, JSONL, CSV, YAML, XML, or free-form log lines..."
              className="w-full rounded-md border border-cd-border bg-cd-surface p-3.5 font-mono text-xs leading-relaxed text-cd-silver focus:border-cd-gold focus:outline-none"
            />

            <label className="flex cursor-pointer items-start gap-3 py-1 text-xs text-cd-silver">
              <input
                type="checkbox"
                checked={redactIdentifiers}
                onChange={(e) => onToggleRedact(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-cd-gold"
              />
              <span>
                <strong className="inline-flex items-center gap-1.5 font-medium text-cd-ivory">
                  <ShieldCheck className="h-3.5 w-3.5 text-cd-gold" />
                  Pseudonymize actor &amp; session IDs
                </strong>
                <span className="mt-0.5 block text-cd-platinum">
                  Hashes <code className="font-mono text-cd-silver">user_id</code>,{" "}
                  <code className="font-mono text-cd-silver">operator_id</code>, and{" "}
                  <code className="font-mono text-cd-silver">session_id</code> before packaging so
                  compliance teams can review logs without raw personal identifiers.
                </span>
              </span>
            </label>

            {error && (
              <div className="rounded-md border border-red-300 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-800/60 dark:bg-red-950/40 dark:text-red-200">
                {error}
              </div>
            )}

            <div className="pt-2">
              <button
                type="button"
                onClick={onGenerate}
                disabled={loading}
                className="cd-btn-gold inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm disabled:opacity-50"
              >
                <Play className="h-4 w-4" strokeWidth={1.6} />
                {loading ? "Processing Traces..." : "Build Technical File"}
              </button>
            </div>
          </div>
        </section>

        {/* Right: Executable Policy Rules */}
        <section className="lg:col-span-6">
          <div className="border-b border-cd-border pb-4">
            <div className="font-mono text-[11px] tracking-[0.18em] text-cd-platinum uppercase">
              Policy Architecture
            </div>
            <h2 className="mt-1.5 font-heading text-3xl font-semibold tracking-tight text-cd-ivory sm:text-4xl">
              Mapping Policy Rules
            </h2>
            <p className="mt-1.5 text-sm text-cd-platinum">
              Executable rules translating runtime telemetry into EU AI Act articles and Annex IV
              sections (mapper v2.0.0).
            </p>
          </div>

          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-cd-border text-cd-gold">
                <tr>
                  <th className="py-2.5 pr-4 font-semibold">Condition</th>
                  <th className="py-2.5 pr-4 font-semibold">EU AI Act Articles</th>
                  <th className="py-2.5 pr-4 font-semibold">Annex IV</th>
                  <th className="py-2.5 font-semibold">Evidence Type</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cd-border">
                {policyRules.map((rule) => (
                  <tr key={rule.id} className="align-top transition-colors hover:bg-cd-surface/70">
                    <td className="py-3 pr-4 font-mono text-[11px] text-cd-ivory">
                      {rule.trigger}
                    </td>
                    <td className="py-3 pr-4 text-cd-silver">
                      {rule.articles.map((a) => a.split("–")[0].trim()).join(", ")}
                    </td>
                    <td className="py-3 pr-4 font-mono tabular-nums text-cd-platinum">
                      {rule.annex_sections.map((s) => `§${s.split(".")[0]}`).join(", ")}
                    </td>
                    <td className="py-3 font-mono text-[11px] text-cd-platinum">
                      {rule.evidence_type}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Data Quality & Ingestion Issues Report */}
      <section className="border-t border-cd-border pt-8">
        <div className="flex flex-wrap items-baseline justify-between gap-4 border-b border-cd-border pb-3">
          <div>
            <h2 className="font-heading text-2xl font-semibold text-cd-ivory">Ingestion Quality Report</h2>
            <p className="mt-0.5 text-xs text-cd-platinum">{ingestionReport.quality_formula}</p>
          </div>
          <div className="font-mono text-xs tabular-nums text-cd-gold">
            Format: {ingestionReport.detected_format.toUpperCase()} · Quality:{" "}
            {ingestionReport.quality_score}%
          </div>
        </div>

        <dl className="mt-4 grid grid-cols-2 gap-4 text-xs sm:grid-cols-6">
          <div>
            <dt className="text-cd-platinum">Total records</dt>
            <dd className="mt-0.5 font-mono text-base tabular-nums text-cd-ivory">
              {ingestionReport.total_records}
            </dd>
          </div>
          <div>
            <dt className="text-cd-platinum">Valid</dt>
            <dd className="mt-0.5 font-mono text-base tabular-nums text-cd-ivory">
              {ingestionReport.valid_records}
            </dd>
          </div>
          <div>
            <dt className="text-cd-platinum">Malformed</dt>
            <dd className="mt-0.5 font-mono text-base tabular-nums text-cd-ivory">
              {ingestionReport.malformed_records}
            </dd>
          </div>
          <div>
            <dt className="text-cd-platinum">Duplicates</dt>
            <dd className="mt-0.5 font-mono text-base tabular-nums text-cd-ivory">
              {ingestionReport.duplicate_count}
            </dd>
          </div>
          <div>
            <dt className="text-cd-platinum">Missing ts</dt>
            <dd className="mt-0.5 font-mono text-base tabular-nums text-cd-ivory">
              {ingestionReport.missing_timestamp_count}
            </dd>
          </div>
          <div>
            <dt className="text-cd-platinum">Invalid ts</dt>
            <dd className="mt-0.5 font-mono text-base tabular-nums text-cd-ivory">
              {ingestionReport.invalid_timestamp_count}
            </dd>
          </div>
        </dl>

        {ingestionReport.issues.length > 0 && (
          <div className="mt-6 overflow-x-auto border-t border-cd-border">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-cd-border text-cd-gold">
                <tr>
                  <th className="py-2.5 pr-4 font-semibold">Line</th>
                  <th className="py-2.5 pr-4 font-semibold">Source</th>
                  <th className="py-2.5 pr-4 font-semibold">Level</th>
                  <th className="py-2.5 pr-4 font-semibold">Reason</th>
                  <th className="py-2.5 font-semibold">Snippet</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cd-border">
                {ingestionReport.issues.map((issue, idx) => (
                  <tr key={idx}>
                    <td className="py-2.5 pr-4 font-mono tabular-nums text-cd-platinum">
                      {issue.line || "—"}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-cd-silver">{issue.source}</td>
                    <td className="py-2.5 pr-4 whitespace-nowrap text-cd-gold">
                      <span className="inline-flex items-center gap-1">
                        <AlertTriangle className="h-3 w-3" />
                        {issue.severity}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4 text-cd-ivory">{issue.reason}</td>
                    <td className="max-w-xs truncate py-2.5 font-mono text-[11px] text-cd-platinum">
                      {issue.snippet}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <CustomRulePackPanel events={events} />
    </div>
  );
}
