import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  FileSpreadsheet,
  FileText,
  Layers,
  Play,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";
import type {
  AIActMapping,
  TechnicalFile,
  TraceEvent,
} from "../../src/techfile/models";

interface GenerateResponse {
  technicalFile: TechnicalFile;
  events: TraceEvent[];
  mappings: AIActMapping[];
  markdown: string;
}

type ActiveTab = "sections" | "evidence" | "events" | "markdown";

export default function App() {
  const [systemName, setSystemName] = useState("Demo High-Risk AI System");
  const [systemVersion, setSystemVersion] = useState("1.0.0");
  const [provider, setProvider] = useState("Cloud Dynasty Labs");
  const [intendedPurpose, setIntendedPurpose] = useState(
    "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support."
  );
  const [tracesText, setTracesText] = useState("");
  const [result, setResult] = useState<GenerateResponse | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>("sections");
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [eventFilter, setEventFilter] = useState("");
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const runGenerate = async (
    overrideTraces?: string,
    overrideMeta?: {
      systemName: string;
      systemVersion: string;
      provider: string;
      intendedPurpose: string;
    }
  ) => {
    setLoading(true);
    setError(null);
    try {
      const payload = {
        tracesText: overrideTraces ?? tracesText,
        systemName: overrideMeta?.systemName ?? systemName,
        systemVersion: overrideMeta?.systemVersion ?? systemVersion,
        provider: overrideMeta?.provider ?? provider,
        intendedPurpose: overrideMeta?.intendedPurpose ?? intendedPurpose,
      };
      const res = await fetch("/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        throw new Error(`Generation failed (${res.status})`);
      }
      const data: GenerateResponse = await res.json();
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate technical file");
    } finally {
      setLoading(false);
    }
  };

  const loadSample = async (autoRun = false) => {
    setError(null);
    try {
      const res = await fetch("/api/sample");
      if (!res.ok) throw new Error("Could not load sample traces");
      const data = await res.json();
      setTracesText(data.tracesText);
      if (data.defaults) {
        setSystemName(data.defaults.systemName);
        setSystemVersion(data.defaults.systemVersion);
        setProvider(data.defaults.provider);
        setIntendedPurpose(data.defaults.intendedPurpose);
      }
      if (autoRun) {
        await runGenerate(data.tracesText, data.defaults);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sample traces");
    }
  };

  useEffect(() => {
    void loadSample(true);
  }, []);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setTracesText(text);
    await runGenerate(text);
  };

  const handleExport = async (format: "md" | "json" | "docx" | "pdf") => {
    if (!result?.technicalFile) return;
    setExporting(format);
    setError(null);
    try {
      const res = await fetch(`/api/export/${format}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ technicalFile: result.technicalFile }),
      });
      if (!res.ok) throw new Error(`Export ${format.toUpperCase()} failed`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${result.technicalFile.file_id}_technical_file.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Export failed");
    } finally {
      setExporting(null);
    }
  };

  const mappingByEventId = useMemo(() => {
    const map = new Map<string, AIActMapping>();
    if (!result) return map;
    for (const m of result.mappings) {
      for (const id of m.event_ids) {
        map.set(id, m);
      }
    }
    return map;
  }, [result]);

  const filteredEvents = useMemo(() => {
    if (!result) return [];
    const q = eventFilter.trim().toLowerCase();
    if (!q) return result.events;
    return result.events.filter(
      (ev) =>
        ev.event_id.toLowerCase().includes(q) ||
        ev.category.toLowerCase().includes(q) ||
        ev.source.toLowerCase().includes(q) ||
        ev.message.toLowerCase().includes(q)
    );
  }, [result, eventFilter]);

  const stats = (result?.technicalFile.evidence_packet?.summary_stats ?? {}) as Record<string, unknown>;

  return (
    <div className="min-h-screen bg-[#030509] text-[#F4F3EF]">
      {/* Header */}
      <header className="border-b border-[#252F3D] bg-[#080F1D]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold tracking-[0.22em] text-[#C8A96B]">
              <ShieldCheck className="h-4 w-4" />
              CLOUD DYNASTY · BEYOND BOUNDARIES. BEYOND TIME.
            </div>
            <h1 className="mt-1 text-xl font-bold tracking-wide text-[#F4F3EF]">
              TECHFILE BUILDER
            </h1>
            <p className="text-xs text-[#AAB7C8]">
              Runtime Traces → Audit-Ready EU AI Act Technical Files (Articles 9–15 &amp; Annex IV)
            </p>
          </div>

          {result && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => handleExport("md")}
                disabled={Boolean(exporting)}
                className="inline-flex items-center gap-1.5 rounded border border-[#252F3D] bg-[#101827] px-3 py-1.5 text-xs font-medium text-[#D9E0E8] transition hover:border-[#C8A96B] hover:text-[#C8A96B] disabled:opacity-50"
              >
                <FileText className="h-3.5 w-3.5" />
                {exporting === "md" ? "Exporting..." : "Markdown"}
              </button>
              <button
                onClick={() => handleExport("json")}
                disabled={Boolean(exporting)}
                className="inline-flex items-center gap-1.5 rounded border border-[#252F3D] bg-[#101827] px-3 py-1.5 text-xs font-medium text-[#D9E0E8] transition hover:border-[#C8A96B] hover:text-[#C8A96B] disabled:opacity-50"
              >
                <FileCode2 className="h-3.5 w-3.5" />
                {exporting === "json" ? "Exporting..." : "JSON"}
              </button>
              <button
                onClick={() => handleExport("docx")}
                disabled={Boolean(exporting)}
                className="inline-flex items-center gap-1.5 rounded border border-[#252F3D] bg-[#101827] px-3 py-1.5 text-xs font-medium text-[#D9E0E8] transition hover:border-[#C8A96B] hover:text-[#C8A96B] disabled:opacity-50"
              >
                <FileSpreadsheet className="h-3.5 w-3.5" />
                {exporting === "docx" ? "Exporting..." : "DOCX"}
              </button>
              <button
                onClick={() => handleExport("pdf")}
                disabled={Boolean(exporting)}
                className="inline-flex items-center gap-1.5 rounded bg-[#C8A96B] px-3 py-1.5 text-xs font-semibold text-[#030509] transition hover:bg-[#d8bb80] disabled:opacity-50"
              >
                <Download className="h-3.5 w-3.5" />
                {exporting === "pdf" ? "Exporting..." : "Export PDF"}
              </button>
            </div>
          )}
        </div>
      </header>

      <main className="mx-auto grid max-w-7xl grid-cols-1 gap-6 px-6 py-6 lg:grid-cols-12">
        {/* Left Sidebar: System Metadata & Trace Input */}
        <section className="space-y-4 lg:col-span-4">
          <div className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-4">
            <h2 className="mb-3 text-xs font-semibold tracking-wider text-[#C8A96B] uppercase">
              System Declaration
            </h2>
            <div className="space-y-3">
              <div>
                <label className="mb-1 block text-xs text-[#AAB7C8]">System Name</label>
                <input
                  type="text"
                  value={systemName}
                  onChange={(e) => setSystemName(e.target.value)}
                  className="w-full rounded border border-[#252F3D] bg-[#101827] px-3 py-1.5 text-sm text-[#F4F3EF] focus:border-[#C8A96B] focus:outline-none"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-[#AAB7C8]">Version</label>
                  <input
                    type="text"
                    value={systemVersion}
                    onChange={(e) => setSystemVersion(e.target.value)}
                    className="w-full rounded border border-[#252F3D] bg-[#101827] px-3 py-1.5 text-sm text-[#F4F3EF] focus:border-[#C8A96B] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-[#AAB7C8]">Provider</label>
                  <input
                    type="text"
                    value={provider}
                    onChange={(e) => setProvider(e.target.value)}
                    className="w-full rounded border border-[#252F3D] bg-[#101827] px-3 py-1.5 text-sm text-[#F4F3EF] focus:border-[#C8A96B] focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[#AAB7C8]">Intended Purpose</label>
                <textarea
                  rows={2}
                  value={intendedPurpose}
                  onChange={(e) => setIntendedPurpose(e.target.value)}
                  className="w-full rounded border border-[#252F3D] bg-[#101827] px-3 py-1.5 text-sm text-[#F4F3EF] focus:border-[#C8A96B] focus:outline-none"
                />
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-4">
            <div className="mb-2 flex items-center justify-between">
              <h2 className="text-xs font-semibold tracking-wider text-[#C8A96B] uppercase">
                Runtime Traces (JSON / JSONL / Log)
              </h2>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void loadSample(false)}
                  className="inline-flex items-center gap-1 rounded border border-[#252F3D] bg-[#101827] px-2 py-1 text-[11px] text-[#D9E0E8] hover:border-[#C8A96B]"
                >
                  <Sparkles className="h-3 w-3 text-[#C8A96B]" />
                  Sample
                </button>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1 rounded border border-[#252F3D] bg-[#101827] px-2 py-1 text-[11px] text-[#D9E0E8] hover:border-[#C8A96B]"
                >
                  <Upload className="h-3 w-3 text-[#C8A96B]" />
                  Upload
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".jsonl,.json,.log,.txt"
                  onChange={handleFileUpload}
                  className="hidden"
                />
              </div>
            </div>

            <textarea
              rows={13}
              value={tracesText}
              onChange={(e) => setTracesText(e.target.value)}
              placeholder='Paste JSON Lines, a JSON array, or free-form log lines...'
              className="w-full rounded border border-[#252F3D] bg-[#030509] p-3 font-mono text-xs text-[#D9E0E8] focus:border-[#C8A96B] focus:outline-none"
            />

            <button
              type="button"
              onClick={() => void runGenerate()}
              disabled={loading}
              className="mt-3 flex w-full items-center justify-center gap-2 rounded bg-[#C8A96B] px-4 py-2 text-sm font-semibold text-[#030509] transition hover:bg-[#d8bb80] disabled:opacity-50"
            >
              <Play className="h-4 w-4" />
              {loading ? "Generating Technical File..." : "Build Technical File"}
            </button>

            {error && (
              <div className="mt-3 rounded border border-red-800/60 bg-red-950/40 px-3 py-2 text-xs text-red-200">
                {error}
              </div>
            )}
          </div>
        </section>

        {/* Right Main Content: Generated Technical File */}
        <section className="space-y-4 lg:col-span-8">
          {result ? (
            <>
              {/* Metrics Summary Row */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-3">
                  <div className="text-[11px] text-[#AAB7C8]">File ID</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-[#C8A96B]">
                    {result.technicalFile.file_id}
                  </div>
                </div>
                <div className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-3">
                  <div className="text-[11px] text-[#AAB7C8]">Events Processed</div>
                  <div className="mt-1 text-lg font-bold text-[#F4F3EF]">
                    {String(stats.total_events ?? 0)}
                  </div>
                </div>
                <div className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-3">
                  <div className="text-[11px] text-[#AAB7C8]">Oversight Actions</div>
                  <div className="mt-1 text-lg font-bold text-[#D9E0E8]">
                    {String(stats.oversight_actions ?? 0)}
                  </div>
                </div>
                <div className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-3">
                  <div className="text-[11px] text-[#AAB7C8]">Risk Flags</div>
                  <div className="mt-1 text-lg font-bold text-[#C8A96B]">
                    {String(stats.risk_flags ?? 0)}
                  </div>
                </div>
              </div>

              {/* Navigation Tabs */}
              <div className="flex flex-wrap gap-2 border-b border-[#252F3D] pb-2">
                {[
                  { id: "sections" as const, label: `Annex IV Sections (${result.technicalFile.sections.length})` },
                  {
                    id: "evidence" as const,
                    label: `Evidence Packet (${result.technicalFile.evidence_packet?.items.length ?? 0})`,
                  },
                  { id: "events" as const, label: `Normalized Events (${result.events.length})` },
                  { id: "markdown" as const, label: "Markdown Report" },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    className={`rounded px-3 py-1.5 text-xs font-medium transition ${
                      activeTab === tab.id
                        ? "bg-[#C8A96B] text-[#030509]"
                        : "border border-[#252F3D] bg-[#101827] text-[#AAB7C8] hover:text-[#F4F3EF]"
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {/* Tab Content */}
              {activeTab === "sections" && (
                <div className="space-y-3">
                  {result.technicalFile.sections.map((sec) => {
                    const pct = Math.round(sec.completeness * 100);
                    return (
                      <article
                        key={sec.section_id}
                        className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-4"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-sm font-semibold text-[#F4F3EF]">{sec.title}</h3>
                          <span className="font-mono text-xs font-semibold text-[#C8A96B]">
                            {pct}% completeness
                          </span>
                        </div>
                        <div className="mt-2 h-1.5 w-full overflow-hidden rounded bg-[#101827]">
                          <div
                            className="h-full bg-[#C8A96B]"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                        <pre className="mt-3 whitespace-pre-wrap font-sans text-xs leading-relaxed text-[#D9E0E8]">
                          {sec.content}
                        </pre>
                        {sec.gaps.length > 0 && (
                          <div className="mt-3 rounded border border-[#252F3D] bg-[#101827] p-2.5">
                            <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[#C8A96B]">
                              <AlertTriangle className="h-3.5 w-3.5" />
                              Identified Documentation Gaps
                            </div>
                            <ul className="mt-1 list-inside list-disc space-y-0.5 text-xs text-[#AAB7C8]">
                              {sec.gaps.map((g, idx) => (
                                <li key={idx}>{g}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </article>
                    );
                  })}
                </div>
              )}

              {activeTab === "evidence" && result.technicalFile.evidence_packet && (
                <div className="space-y-3">
                  <div className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-4 text-xs text-[#AAB7C8]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span>
                        Packet ID:{" "}
                        <strong className="font-mono text-[#C8A96B]">
                          {result.technicalFile.evidence_packet.packet_id}
                        </strong>
                      </span>
                      <span>
                        Period: {result.technicalFile.evidence_packet.period_start ?? "N/A"} →{" "}
                        {result.technicalFile.evidence_packet.period_end ?? "N/A"}
                      </span>
                    </div>
                  </div>

                  {result.technicalFile.evidence_packet.items.map((item) => (
                    <div
                      key={item.item_id}
                      className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="text-sm font-semibold text-[#C8A96B]">{item.title}</h3>
                        <span className="font-mono text-[11px] text-[#AAB7C8]">
                          SHA-256: {item.integrity_hash}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-[#D9E0E8]">{item.summary}</p>
                      <div className="mt-2 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
                        <div className="rounded border border-[#252F3D] bg-[#101827] p-2">
                          <span className="font-semibold text-[#AAB7C8]">AI Act Articles: </span>
                          <span className="text-[#F4F3EF]">{item.articles.join(", ")}</span>
                        </div>
                        <div className="rounded border border-[#252F3D] bg-[#101827] p-2">
                          <span className="font-semibold text-[#AAB7C8]">Annex IV: </span>
                          <span className="text-[#F4F3EF]">{item.annex_sections.join(", ")}</span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {activeTab === "events" && (
                <div className="space-y-3">
                  <input
                    type="text"
                    value={eventFilter}
                    onChange={(e) => setEventFilter(e.target.value)}
                    placeholder="Filter events by ID, category, source, or message..."
                    className="w-full rounded border border-[#252F3D] bg-[#080F1D] px-3 py-2 text-xs text-[#F4F3EF] focus:border-[#C8A96B] focus:outline-none"
                  />
                  <div className="overflow-x-auto rounded-lg border border-[#252F3D] bg-[#080F1D]">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-[#252F3D] bg-[#101827] text-[#C8A96B]">
                        <tr>
                          <th className="px-3 py-2">Event ID</th>
                          <th className="px-3 py-2">Category</th>
                          <th className="px-3 py-2">Severity</th>
                          <th className="px-3 py-2">Source</th>
                          <th className="px-3 py-2">AI Act Articles</th>
                          <th className="px-3 py-2">Message</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#252F3D]">
                        {filteredEvents.map((ev) => {
                          const mapping = mappingByEventId.get(ev.event_id);
                          return (
                            <tr key={ev.event_id} className="hover:bg-[#101827]/60">
                              <td className="px-3 py-2 font-mono text-[#D9E0E8]">{ev.event_id}</td>
                              <td className="px-3 py-2 text-[#C8A96B]">{ev.category}</td>
                              <td className="px-3 py-2 text-[#AAB7C8]">{ev.severity}</td>
                              <td className="px-3 py-2 text-[#AAB7C8]">{ev.source}</td>
                              <td className="px-3 py-2 text-[#D9E0E8]">
                                {mapping?.articles.map((a) => a.split("–")[0].trim()).join(", ")}
                              </td>
                              <td className="px-3 py-2 text-[#F4F3EF]">{ev.message}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {activeTab === "markdown" && (
                <div className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-4">
                  <pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap font-mono text-xs text-[#D9E0E8]">
                    {result.markdown}
                  </pre>
                </div>
              )}
            </>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-lg border border-[#252F3D] bg-[#080F1D] text-sm text-[#AAB7C8]">
              <Layers className="mr-2 h-4 w-4 text-[#C8A96B]" />
              Loading sample traces and generating technical file...
            </div>
          )}

          <footer className="rounded-lg border border-[#252F3D] bg-[#080F1D] p-3 text-[11px] text-[#AAB7C8]">
            <div className="flex items-center gap-1.5 font-semibold text-[#C8A96B]">
              <CheckCircle2 className="h-3.5 w-3.5" />
              CLOUD DYNASTY — Built on Vision. United by Purpose. Defined by Infinity.
            </div>
            <p className="mt-1">
              Note: Generates a structured starting point for EU AI Act Article 11 / Annex IV
              documentation from runtime traces. Does not constitute legal advice or a signed EU
              Declaration of Conformity.
            </p>
          </footer>
        </section>
      </main>
    </div>
  );
}
