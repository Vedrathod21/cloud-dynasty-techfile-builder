import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  Download,
  FileCode2,
  FileSpreadsheet,
  FileText,
  Moon,
  Sun,
} from "lucide-react";
import type {
  AIActMapping,
  AnalyticsSummary,
  ArticleCoverageRow,
  FrameworkSummary,
  IngestionReport,
  OversightActionStatus,
  OversightDecisionRecord,
  PolicyRuleDescriptor,
  RiskItem,
  RiskSeverityLevel,
  TechnicalFile,
  TechnicalFileSection,
  TraceEvent,
} from "../../src/techfile/models";
import type { DetachedSignatureEnvelope } from "../../src/techfile/signing";
import { EXTRA_PRESETS, type TracePreset } from "./presets";
import { buildLiveMarkdownPreview } from "./markdownPreview";
import { useExportActions } from "./hooks/useExportActions";
import { useLocalWorkspaces } from "./hooks/useLocalWorkspaces";
import { OverviewView, type SavedSnapshot } from "./components/OverviewView";
import { PipelineView } from "./components/PipelineView";
import { EvidenceView } from "./components/EvidenceView";
import { RiskAnalyticsView } from "./components/RiskAnalyticsView";
import { TechnicalFileView } from "./components/TechnicalFileView";
import { EventInspectorModal } from "./components/EventInspectorModal";

interface GenerateResponse {
  technicalFile: TechnicalFile;
  events: TraceEvent[];
  mappings: AIActMapping[];
  articleCoverage: ArticleCoverageRow[];
  policyRules: PolicyRuleDescriptor[];
  ingestionReport: IngestionReport;
  frameworks: FrameworkSummary[];
  risks: RiskItem[];
  analytics: AnalyticsSummary;
  markdown: string;
}

type WorkspaceView = "overview" | "pipeline" | "evidence" | "risk" | "file";

const SNAPSHOTS_KEY = "techfile_builder_snapshots_v2";
const THEME_KEY = "techfile_builder_theme_v1";

function loadInitialTheme(): "dark" | "light" {
  try {
    const stored = localStorage.getItem(THEME_KEY);
    if (stored === "light" || stored === "dark") return stored;
  } catch {
    // Ignore storage access errors
  }
  return "dark";
}

function loadSnapshotsFromStorage(): SavedSnapshot[] {
  try {
    const raw = localStorage.getItem(SNAPSHOTS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function severityFromScore(score: number): RiskSeverityLevel {
  if (score >= 16) return "critical";
  if (score >= 10) return "high";
  if (score >= 5) return "medium";
  return "low";
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export default function App() {
  const [view, setView] = useState<WorkspaceView>("overview");
  const [systemName, setSystemName] = useState("Demo High-Risk AI System");
  const [systemVersion, setSystemVersion] = useState("1.0.0");
  const [provider, setProvider] = useState("Cloud Dynasty Labs");
  const [intendedPurpose, setIntendedPurpose] = useState(
    "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support."
  );
  const [tracesText, setTracesText] = useState("");
  const [formatHint, setFormatHint] = useState("");
  const [redactIdentifiers, setRedactIdentifiers] = useState(true);
  const [defaultPreset, setDefaultPreset] = useState<TracePreset | null>(null);
  const [activePresetId, setActivePresetId] = useState("default-sample");

  const [result, setResult] = useState<GenerateResponse | null>(null);
  const [oversightNotes, setOversightNotes] = useState<Record<string, string>>({});
  const [oversightDecisions, setOversightDecisions] = useState<
    Record<string, OversightDecisionRecord>
  >({});
  const [signatureEnvelope, setSignatureEnvelope] = useState<DetachedSignatureEnvelope | null>(
    null
  );
  const [thresholds, setThresholds] = useState<{
    maxErrorRate: number;
    maxLatencyMs: number;
    minConfidence: number;
    maxRiskFlags: number;
  }>({
    maxErrorRate: 5,
    maxLatencyMs: 2000,
    minConfidence: 0.75,
    maxRiskFlags: 2,
  });
  const [loading, setLoading] = useState(false);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [evidenceFilter, setEvidenceFilter] = useState("");
  const [focusedSectionId, setFocusedSectionId] = useState<string | undefined>(undefined);
  const [inspected, setInspected] = useState<{ event: TraceEvent; mapping?: AIActMapping } | null>(
    null
  );
  const [snapshots, setSnapshots] = useState<SavedSnapshot[]>(loadSnapshotsFromStorage);
  const [theme, setTheme] = useState<"dark" | "light">(loadInitialTheme);

  const { exporting, handleExport } = useExportActions({
    technicalFile: result?.technicalFile ?? null,
    risks: result?.risks ?? [],
    oversightNotes,
    oversightDecisions,
    onNotice: setNotice,
    onError: setError,
    onCloseMenu: () => setExportMenuOpen(false),
  });

  const {
    workspaces,
    activeWorkspaceId,
    upsertWorkspace,
    clearActiveWorkspace,
    selectActiveWorkspaceId,
    deleteWorkspace,
    exportWorkspaces,
    importWorkspaces,
  } = useLocalWorkspaces({ onNotice: setNotice, onError: setError });

  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // Ignore storage quota errors
    }
  }, [theme]);

  const presets = useMemo(() => {
    return defaultPreset ? [defaultPreset, ...EXTRA_PRESETS] : EXTRA_PRESETS;
  }, [defaultPreset]);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 2600);
    return () => clearTimeout(t);
  }, [notice]);

  const persistSnapshots = (next: SavedSnapshot[]) => {
    setSnapshots(next);
    try {
      localStorage.setItem(SNAPSHOTS_KEY, JSON.stringify(next.slice(0, 12)));
    } catch {
      // Ignore storage quota errors
    }
  };

  const runGenerate = async (overrides?: {
    tracesText?: string;
    systemName?: string;
    systemVersion?: string;
    provider?: string;
    intendedPurpose?: string;
    redactIdentifiers?: boolean;
    formatHint?: string;
    sourceName?: string;
    thresholds?: {
      maxErrorRate: number;
      maxLatencyMs: number;
      minConfidence: number;
      maxRiskFlags: number;
    };
    switchToOverview?: boolean;
    preserveWorkspace?: {
      technicalFile: TechnicalFile | null;
      risks: RiskItem[];
      signatureEnvelope: DetachedSignatureEnvelope | null;
    };
  }) => {
    setLoading(true);
    setError(null);
    try {
      const payload = {
        tracesText: overrides?.tracesText ?? tracesText,
        systemName: overrides?.systemName ?? systemName,
        systemVersion: overrides?.systemVersion ?? systemVersion,
        provider: overrides?.provider ?? provider,
        intendedPurpose: overrides?.intendedPurpose ?? intendedPurpose,
        redactIdentifiers: overrides?.redactIdentifiers ?? redactIdentifiers,
        formatHint: overrides?.formatHint ?? (formatHint || undefined),
        sourceName: overrides?.sourceName ?? "web-input",
        thresholds: overrides?.thresholds ?? thresholds,
      };
      const res = await fetch("/api/v1/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.error || `Generation failed (${res.status})`);
      }
      const data: GenerateResponse = await res.json();
      if (overrides?.preserveWorkspace) {
        setResult({
          ...data,
          technicalFile: overrides.preserveWorkspace.technicalFile ?? data.technicalFile,
          risks:
            overrides.preserveWorkspace.risks.length > 0
              ? overrides.preserveWorkspace.risks
              : data.risks,
        });
        setSignatureEnvelope(overrides.preserveWorkspace.signatureEnvelope);
      } else {
        setResult(data);
        setSignatureEnvelope(null);
      }
      if (overrides?.switchToOverview) {
        setView("overview");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate technical file");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    (async () => {
      try {
        const res = await fetch("/api/sample");
        if (!res.ok) throw new Error("Failed to load sample traces");
        const data = await res.json();
        const preset: TracePreset = {
          id: "default-sample",
          label: "Default Sample Traces",
          systemName: data.defaults?.systemName ?? "Demo High-Risk AI System",
          systemVersion: data.defaults?.systemVersion ?? "1.0.0",
          provider: data.defaults?.provider ?? "Cloud Dynasty Labs",
          intendedPurpose:
            data.defaults?.intendedPurpose ??
            "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
          tracesText: data.tracesText ?? "",
        };
        setDefaultPreset(preset);
        setSystemName(preset.systemName);
        setSystemVersion(preset.systemVersion);
        setProvider(preset.provider);
        setIntendedPurpose(preset.intendedPurpose);
        setTracesText(preset.tracesText);
        await runGenerate({
          tracesText: preset.tracesText,
          systemName: preset.systemName,
          systemVersion: preset.systemVersion,
          provider: preset.provider,
          intendedPurpose: preset.intendedPurpose,
          redactIdentifiers: true,
          sourceName: "sample_traces.jsonl",
        });
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to initialize workspace");
      }
    })();
  }, []);

  const handleSelectPreset = async (presetId: string) => {
    const found = presets.find((p) => p.id === presetId);
    if (!found) return;
    setActivePresetId(found.id);
    setFormatHint("");
    setSystemName(found.systemName);
    setSystemVersion(found.systemVersion);
    setProvider(found.provider);
    setIntendedPurpose(found.intendedPurpose);
    setTracesText(found.tracesText);
    await runGenerate({
      tracesText: found.tracesText,
      systemName: found.systemName,
      systemVersion: found.systemVersion,
      provider: found.provider,
      intendedPurpose: found.intendedPurpose,
      formatHint: "",
      sourceName: `${found.id}.jsonl`,
    });
    setNotice(`Loaded ${found.label}`);
  };

  const handleUploadFile = async (file: File) => {
    const lowerName = file.name.toLowerCase();
    if (lowerName.endsWith(".zip")) {
      setLoading(true);
      setError(null);
      try {
        const buf = await file.arrayBuffer();
        const zipBase64 = arrayBufferToBase64(buf);
        const res = await fetch("/api/v1/ingest-zip", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            zipBase64,
            fileName: file.name,
            systemName,
            systemVersion,
            provider,
            intendedPurpose,
            redactIdentifiers,
          }),
        });
        if (!res.ok) {
          const body = await res.json().catch(() => null);
          throw new Error(body?.error || "Failed to ingest ZIP archive.");
        }
        const data: GenerateResponse = await res.json();
        setResult(data);
        setSignatureEnvelope(null);
        setNotice(`Ingested archive ${file.name} (${data.events.length} events)`);
      } catch (err) {
        setError(err instanceof Error ? err.message : "ZIP ingestion failed");
      } finally {
        setLoading(false);
      }
      return;
    }

    const isStreamCandidate =
      lowerName.endsWith(".ndjson") ||
      (file.size > 4 * 1024 * 1024 && (lowerName.endsWith(".jsonl") || lowerName.endsWith(".csv")));
    if (isStreamCandidate) {
      setLoading(true);
      setError(null);
      try {
        const streamFormat = lowerName.endsWith(".csv") ? "csv" : "jsonl";
        const params = new URLSearchParams({
          format: streamFormat,
          redact: String(redactIdentifiers),
          sourceName: file.name,
          systemName,
          systemVersion,
          provider,
          intendedPurpose,
        });
        const res = await fetch(`/api/v1/ingest-stream?${params.toString()}`, {
          method: "POST",
          headers: {
            "Content-Type": streamFormat === "csv" ? "text/csv" : "application/x-ndjson",
          },
          body: file,
        });
        if (!res.ok) {
          const body = await res.json().catch(() => null);
          throw new Error(body?.error || `Stream ingestion failed (${res.status})`);
        }
        const data: GenerateResponse & {
          stream_meta?: { bytes_read: number; truncated: boolean; format: string };
        } = await res.json();
        setResult(data);
        setSignatureEnvelope(null);
        setActivePresetId("default-sample");
        setNotice(
          `Stream-ingested ${file.name} (${data.events.length} events${
            data.stream_meta?.truncated ? ", truncated at limit" : ""
          })`
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : "Streaming ingestion failed");
      } finally {
        setLoading(false);
      }
      return;
    }

    const text = await file.text();
    setTracesText(text);
    setActivePresetId("default-sample");
    await runGenerate({ tracesText: text, sourceName: file.name, formatHint: "" });
    setNotice(`Imported ${file.name}`);
  };

  const handleUpdateSection = (
    sectionId: string,
    updates: Partial<Pick<TechnicalFileSection, "reviewer_notes" | "addressed_gaps">>
  ) => {
    setResult((prev) => {
      if (!prev) return prev;
      const sections = prev.technicalFile.sections.map((s) =>
        s.section_id === sectionId
          ? { ...s, ...updates, last_updated: new Date().toISOString() }
          : s
      );
      return {
        ...prev,
        technicalFile: {
          ...prev.technicalFile,
          sections,
        },
      };
    });
  };

  const handleUpdateRisk = (riskId: string, updates: Partial<RiskItem>, note: string) => {
    setResult((prev) => {
      if (!prev) return prev;
      const risks = prev.risks.map((r) => {
        if (r.risk_id !== riskId) return r;
        const nextProb = updates.probability ?? r.probability;
        const nextImp = updates.impact ?? r.impact;
        const inherent = nextProb * nextImp;
        return {
          ...r,
          ...updates,
          inherent_score: inherent,
          severity: severityFromScore(inherent),
          history: [
            ...r.history.slice(-10),
            { timestamp: new Date().toISOString(), note },
          ],
        };
      });
      return { ...prev, risks };
    });
  };

  const handleAddRisk = (title: string, category: string, probability: number, impact: number) => {
    setResult((prev) => {
      if (!prev) return prev;
      const score = probability * impact;
      const newRisk: RiskItem = {
        risk_id: `RSK-${String(prev.risks.length + 1).padStart(3, "0")}`,
        title,
        category,
        source_event_ids: [],
        provenance: "manual",
        probability,
        impact,
        inherent_score: score,
        severity: severityFromScore(score),
        mitigation: "",
        residual_probability: null,
        residual_impact: null,
        residual_score: null,
        owner: "Unassigned",
        review_date: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10),
        status: "open",
        rationale: "Manually added risk entry by compliance/engineering reviewer.",
        history: [{ timestamp: new Date().toISOString(), note: "Created manually." }],
      };
      return { ...prev, risks: [newRisk, ...prev.risks] };
    });
    setNotice("Added risk item to register");
  };

  const liveMarkdown = useMemo(
    () => (result ? buildLiveMarkdownPreview(result.technicalFile) : ""),
    [result]
  );

  const handleSaveSnapshot = () => {
    if (!result) return;
    const snap: SavedSnapshot = {
      id: `${result.technicalFile.file_id}-${Date.now()}`,
      savedAt: new Date().toISOString(),
      systemName: result.technicalFile.system_name,
      systemVersion: result.technicalFile.system_version,
      eventCount: result.events.length,
      redacted: Boolean(result.technicalFile.evidence_packet?.redacted),
      technicalFile: result.technicalFile,
    };
    persistSnapshots([snap, ...snapshots]);
    setNotice("Snapshot saved locally");
  };

  const handleRestoreSnapshot = (snap: SavedSnapshot) => {
    setResult((prev) =>
      prev ? { ...prev, technicalFile: snap.technicalFile } : prev
    );
    setSystemName(snap.technicalFile.system_name);
    setSystemVersion(snap.technicalFile.system_version);
    setProvider(snap.technicalFile.provider);
    setIntendedPurpose(snap.technicalFile.intended_purpose);
    setSignatureEnvelope(null);
    setNotice(`Restored ${snap.systemName}`);
  };

  const handleDeleteSnapshot = (id: string) => {
    persistSnapshots(snapshots.filter((s) => s.id !== id));
  };

  const handleSaveWorkspace = () => {
    upsertWorkspace({
      systemName,
      systemVersion,
      provider,
      intendedPurpose,
      tracesText,
      redactIdentifiers,
      thresholds,
      technicalFile: result?.technicalFile ?? null,
      risks: result?.risks ?? [],
      oversightNotes,
      oversightDecisions,
      signatureEnvelope,
    });
  };

  const handleNewWorkspace = () => {
    clearActiveWorkspace();
    setSystemName("New AI System");
    setSystemVersion("1.0.0");
    setProvider("Cloud Dynasty Labs");
    setIntendedPurpose("Describe the AI system's intended purpose and deployment context.");
    setTracesText("");
    setFormatHint("");
    setOversightNotes({});
    setOversightDecisions({});
    setSignatureEnvelope(null);
    setView("pipeline");
    setNotice("Started new local AI system workspace");
  };

  const handleSelectWorkspace = async (id: string) => {
    const ws = workspaces.find((w) => w.id === id);
    if (!ws) return;
    selectActiveWorkspaceId(ws.id);
    setSystemName(ws.systemName);
    setSystemVersion(ws.systemVersion);
    setProvider(ws.provider);
    setIntendedPurpose(ws.intendedPurpose);
    setTracesText(ws.tracesText);
    setRedactIdentifiers(ws.redactIdentifiers);
    setThresholds(ws.thresholds);
    setOversightNotes(ws.oversightNotes ?? {});
    setOversightDecisions(ws.oversightDecisions ?? {});
    setSignatureEnvelope(ws.signatureEnvelope ?? null);

    if (ws.tracesText.trim()) {
      await runGenerate({
        tracesText: ws.tracesText,
        systemName: ws.systemName,
        systemVersion: ws.systemVersion,
        provider: ws.provider,
        intendedPurpose: ws.intendedPurpose,
        redactIdentifiers: ws.redactIdentifiers,
        thresholds: ws.thresholds,
        sourceName: `${ws.id}.jsonl`,
        preserveWorkspace: {
          technicalFile: ws.technicalFile,
          risks: ws.risks,
          signatureEnvelope: ws.signatureEnvelope,
        },
      });
    } else if (ws.technicalFile) {
      setResult((prev) =>
        prev ? { ...prev, technicalFile: ws.technicalFile!, risks: ws.risks } : prev
      );
    }
    setNotice(`Loaded workspace "${ws.systemName}"`);
  };

  const handleRecordOversightDecision = (
    eventId: string,
    status: OversightActionStatus,
    operator: string,
    note: string
  ) => {
    const timestamp = new Date().toISOString();
    const cleanOperator = operator.trim() || "unassigned";
    const cleanNote = note.trim();
    setOversightDecisions((prev) => {
      const existing = prev[eventId];
      const history = [
        ...(existing?.history ?? []),
        { status, operator: cleanOperator, note: cleanNote, timestamp },
      ].slice(-25);
      return {
        ...prev,
        [eventId]: {
          event_id: eventId,
          status,
          operator: cleanOperator,
          note: cleanNote,
          updated_at: timestamp,
          history,
        },
      };
    });
    if (cleanNote) {
      setOversightNotes((prev) => ({ ...prev, [eventId]: cleanNote }));
    }
    setNotice(`Recorded ${status} decision for ${eventId}`);
  };

  const navItems: Array<{ id: WorkspaceView; label: string }> = [
    { id: "overview", label: "Overview" },
    { id: "pipeline", label: "Trace Pipeline" },
    { id: "evidence", label: "Evidence" },
    { id: "risk", label: "Risk & Analytics" },
    { id: "file", label: "Annex IV File" },
  ];

  return (
    <div className="flex min-h-screen flex-col bg-cd-canvas text-cd-ivory">
      {/* Strict 3-zone Top Bar Contract */}
      <header className="sticky top-0 z-30 border-b border-cd-border bg-cd-canvas/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-6 py-4">
          <button
            type="button"
            onClick={() => setView("overview")}
            className="font-display text-base font-bold tracking-tight text-cd-ivory whitespace-nowrap shrink-0 transition-colors hover:text-cd-gold"
          >
            Techfile Builder
          </button>

          <nav
            aria-label="Primary workspace navigation"
            className="flex items-center gap-6 overflow-x-auto"
          >
            {navItems.map((item) => {
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    if (item.id === "evidence") setEvidenceFilter("");
                    if (item.id === "file") setFocusedSectionId(undefined);
                    setView(item.id);
                  }}
                  className={`border-b-2 py-1 text-sm font-medium whitespace-nowrap shrink-0 transition-colors ${
                    active
                      ? "border-cd-gold text-cd-ivory"
                      : "border-transparent text-cd-platinum hover:text-cd-ivory"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="relative shrink-0" ref={exportMenuRef}>
            <button
              type="button"
              disabled={!result || Boolean(exporting)}
              onClick={() => setExportMenuOpen((o) => !o)}
              className="inline-flex items-center gap-1.5 rounded-md bg-cd-gold-btn px-4 py-2 text-xs font-semibold text-[#030509] whitespace-nowrap shrink-0 transition-colors hover:bg-[#d8bb80] disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              {exporting ? `Exporting ${exporting.toUpperCase()}...` : "Export Packet"}
              <ChevronDown className="h-3.5 w-3.5" />
            </button>

            {exportMenuOpen && (
              <div className="absolute right-0 mt-2 w-56 rounded-md border border-cd-border bg-cd-surface py-1 shadow-xl">
                <button
                  type="button"
                  onClick={() => void handleExport("pdf")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileText className="h-3.5 w-3.5 text-cd-gold" />
                  PDF Report (.pdf)
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("pdfa")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileText className="h-3.5 w-3.5 text-cd-gold" />
                  Archival PDF/A-2b (.pdf)
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("risk-pdf")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileText className="h-3.5 w-3.5 text-cd-gold" />
                  Risk Assessment PDF (.pdf)
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("audit-pdf")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileText className="h-3.5 w-3.5 text-cd-gold" />
                  Audit Trail PDF (.pdf)
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("docx")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 text-cd-gold" />
                  Word Document (.docx)
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("md")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileText className="h-3.5 w-3.5 text-cd-platinum" />
                  Markdown (.md)
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("json")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileCode2 className="h-3.5 w-3.5 text-cd-platinum" />
                  Structured JSON (.json)
                </button>
                <div className="my-1 border-t border-cd-border" role="separator" />
                <button
                  type="button"
                  onClick={() => void handleExport("csv")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 text-cd-platinum" />
                  Evidence CSV (.csv)
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("risks-csv")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 text-cd-platinum" />
                  Risk Register CSV (.csv)
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("gaps-csv")}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 text-cd-platinum" />
                  Compliance Gaps CSV (.csv)
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-6 py-8">
        {notice && (
          <div
            role="status"
            className="mb-6 border-b border-cd-gold/40 pb-2 text-xs text-cd-gold"
          >
            {notice}
          </div>
        )}
        {result && error && view !== "pipeline" && (
          <div
            role="alert"
            className="mb-6 flex items-center justify-between gap-4 rounded-md border border-red-300 bg-red-50 px-4 py-2.5 text-xs text-red-800 dark:border-red-800/60 dark:bg-red-950/40 dark:text-red-200"
          >
            <span>{error}</span>
            <button
              type="button"
              onClick={() => setError(null)}
              className="shrink-0 underline hover:opacity-80"
            >
              Dismiss
            </button>
          </div>
        )}

        {!result ? (
          <div className="space-y-4 py-16">
            {error ? (
              <div className="max-w-lg rounded-md border border-red-300 bg-red-50 p-4 text-sm text-red-800 dark:border-red-800/60 dark:bg-red-950/40 dark:text-red-200">
                {error}
              </div>
            ) : (
              <div className="space-y-4">
                <div className="h-8 w-72 rounded bg-cd-surface" />
                <div className="h-4 w-96 rounded bg-cd-surface" />
                <div className="mt-8 grid grid-cols-5 gap-6">
                  <div className="h-20 rounded bg-cd-surface" />
                  <div className="h-20 rounded bg-cd-surface" />
                  <div className="h-20 rounded bg-cd-surface" />
                  <div className="h-20 rounded bg-cd-surface" />
                  <div className="h-20 rounded bg-cd-surface" />
                </div>
              </div>
            )}
          </div>
        ) : (
          <>
            {view === "overview" && (
              <OverviewView
                technicalFile={result.technicalFile}
                articleCoverage={result.articleCoverage}
                ingestionReport={result.ingestionReport}
                frameworks={result.frameworks}
                risks={result.risks}
                snapshots={snapshots}
                workspaces={workspaces}
                activeWorkspaceId={activeWorkspaceId}
                signatureEnvelope={signatureEnvelope}
                onSaveWorkspace={handleSaveWorkspace}
                onNewWorkspace={handleNewWorkspace}
                onSelectWorkspace={(id) => void handleSelectWorkspace(id)}
                onDeleteWorkspace={deleteWorkspace}
                onExportWorkspaces={exportWorkspaces}
                onImportWorkspaces={(file) => void importWorkspaces(file)}
                onUpdateSignature={setSignatureEnvelope}
                onSaveSnapshot={handleSaveSnapshot}
                onRestoreSnapshot={handleRestoreSnapshot}
                onDeleteSnapshot={handleDeleteSnapshot}
                onJumpToEvidence={(filter) => {
                  setEvidenceFilter(filter ?? "");
                  setView("evidence");
                }}
                onJumpToFile={(sectionId) => {
                  setFocusedSectionId(sectionId);
                  setView("file");
                }}
                onJumpToPipeline={() => setView("pipeline")}
                onJumpToRisk={() => setView("risk")}
              />
            )}

            {view === "pipeline" && (
              <PipelineView
                systemName={systemName}
                systemVersion={systemVersion}
                provider={provider}
                intendedPurpose={intendedPurpose}
                tracesText={tracesText}
                formatHint={formatHint}
                redactIdentifiers={redactIdentifiers}
                loading={loading}
                error={error}
                presets={presets}
                activePresetId={activePresetId}
                policyRules={result.policyRules}
                ingestionReport={result.ingestionReport}
                events={result.events}
                onChangeMeta={(field, value) => {
                  if (field === "systemName") setSystemName(value);
                  if (field === "systemVersion") setSystemVersion(value);
                  if (field === "provider") setProvider(value);
                  if (field === "intendedPurpose") setIntendedPurpose(value);
                }}
                onChangeTraces={setTracesText}
                onChangeFormatHint={setFormatHint}
                onToggleRedact={setRedactIdentifiers}
                onSelectPreset={(id) => void handleSelectPreset(id)}
                onUploadFile={(file) => void handleUploadFile(file)}
                onGenerate={() => void runGenerate({ switchToOverview: true })}
              />
            )}

            {view === "evidence" && (
              <EvidenceView
                key={evidenceFilter || "all-evidence"}
                technicalFile={result.technicalFile}
                events={result.events}
                mappings={result.mappings}
                oversightNotes={oversightNotes}
                oversightDecisions={oversightDecisions}
                onUpdateOversightNote={(eventId, note) =>
                  setOversightNotes((prev) => ({ ...prev, [eventId]: note }))
                }
                onRecordOversightDecision={handleRecordOversightDecision}
                initialFilter={evidenceFilter}
                onSelectEvent={(event, mapping) => setInspected({ event, mapping })}
              />
            )}

            {view === "risk" && (
              <RiskAnalyticsView
                technicalFile={result.technicalFile}
                workspaces={workspaces}
                risks={result.risks}
                analytics={result.analytics}
                thresholds={thresholds}
                applyingThresholds={loading}
                onUpdateRisk={handleUpdateRisk}
                onAddRisk={handleAddRisk}
                onApplyThresholds={(nextThresholds) => {
                  setThresholds(nextThresholds);
                  void runGenerate({ thresholds: nextThresholds });
                  setNotice("Updated analytics alert thresholds");
                }}
              />
            )}

            {view === "file" && (
              <TechnicalFileView
                technicalFile={result.technicalFile}
                markdown={liveMarkdown}
                initialSectionId={focusedSectionId}
                onUpdateSection={handleUpdateSection}
              />
            )}
          </>
        )}
      </main>

      <footer className="border-t border-cd-border bg-cd-canvas">
        <div className="mx-auto flex max-w-7xl flex-col justify-between gap-3 px-6 py-5 text-xs text-cd-platinum sm:flex-row sm:items-center">
          <span>Cloud Dynasty · Built on Vision. United by Purpose. Defined by Infinity.</span>
          <div className="flex flex-col items-start gap-2 sm:flex-row sm:items-center sm:gap-4">
            <span className="max-w-xl sm:text-right">
              Generates a structured EU AI Act Article 11 / Annex IV starting point from runtime
              traces; does not constitute legal advice or a signed declaration of conformity.
            </span>
            <button
              type="button"
              onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-cd-border bg-cd-surface px-2.5 py-1.5 text-xs font-medium text-cd-silver whitespace-nowrap transition-colors hover:border-cd-gold hover:text-cd-ivory"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-cd-gold" />
                  Light mode
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-cd-gold" />
                  Dark mode
                </>
              )}
            </button>
          </div>
        </div>
      </footer>

      {inspected && (
        <EventInspectorModal
          event={inspected.event}
          mapping={inspected.mapping}
          redacted={result?.technicalFile.evidence_packet?.redacted}
          onClose={() => setInspected(null)}
        />
      )}
    </div>
  );
}
