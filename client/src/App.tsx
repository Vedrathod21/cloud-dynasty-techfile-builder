import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  Download,
  FileCode2,
  FileSpreadsheet,
  FileText,
  Moon,
  Sun,
} from "lucide-react";
import type { AIActMapping, TraceEvent } from "../../src/techfile/models";
import { useExportActions, type ExportFormat } from "./hooks/useExportActions";
import { useLocalWorkspaces } from "./hooks/useLocalWorkspaces";
import { useTracePipeline } from "./hooks/useTracePipeline";
import { OverviewView, type SavedSnapshot } from "./components/OverviewView";
import { PipelineView } from "./components/PipelineView";
import { EvidenceView } from "./components/EvidenceView";
import { RiskAnalyticsView } from "./components/RiskAnalyticsView";
import { TechnicalFileView } from "./components/TechnicalFileView";
import { EventInspectorModal } from "./components/EventInspectorModal";
import {
  CelestialScrollProgress,
  CloudDynastyEmblem,
} from "./components/CloudDynastyEmblem";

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

const EXPORT_ITEMS: Array<{
  format: ExportFormat;
  label: string;
  group: "primary" | "csv";
  kind: "pdf" | "docx" | "doc" | "json" | "csv";
}> = [
  { format: "pdf", label: "PDF Report (.pdf)", group: "primary", kind: "pdf" },
  { format: "pdfa", label: "Archival PDF/A-2b (.pdf)", group: "primary", kind: "pdf" },
  { format: "risk-pdf", label: "Risk Assessment PDF (.pdf)", group: "primary", kind: "pdf" },
  { format: "audit-pdf", label: "Audit Trail PDF (.pdf)", group: "primary", kind: "pdf" },
  { format: "docx", label: "Word Document (.docx)", group: "primary", kind: "docx" },
  { format: "md", label: "Markdown (.md)", group: "primary", kind: "doc" },
  { format: "json", label: "Structured JSON (.json)", group: "primary", kind: "json" },
  { format: "csv", label: "Evidence CSV (.csv)", group: "csv", kind: "csv" },
  { format: "risks-csv", label: "Risk Register CSV (.csv)", group: "csv", kind: "csv" },
  { format: "gaps-csv", label: "Compliance Gaps CSV (.csv)", group: "csv", kind: "csv" },
];

export default function App() {
  const [view, setView] = useState<WorkspaceView>("overview");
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

  const switchToOverview = useCallback(() => setView("overview"), []);
  const pipeline = useTracePipeline({
    onNotice: setNotice,
    onError: setError,
    onSwitchToOverview: switchToOverview,
  });

  const { exporting, handleExport } = useExportActions({
    technicalFile: pipeline.result?.technicalFile ?? null,
    risks: pipeline.result?.risks ?? [],
    oversightNotes: pipeline.oversightNotes,
    oversightDecisions: pipeline.oversightDecisions,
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

  const handleSaveSnapshot = () => {
    if (!pipeline.result) return;
    const snap: SavedSnapshot = {
      id: `${pipeline.result.technicalFile.file_id}-${Date.now()}`,
      savedAt: new Date().toISOString(),
      systemName: pipeline.result.technicalFile.system_name,
      systemVersion: pipeline.result.technicalFile.system_version,
      eventCount: pipeline.result.events.length,
      redacted: Boolean(pipeline.result.technicalFile.evidence_packet?.redacted),
      technicalFile: pipeline.result.technicalFile,
    };
    persistSnapshots([snap, ...snapshots]);
    setNotice("Snapshot saved locally");
  };

  const handleRestoreSnapshot = (snap: SavedSnapshot) => {
    pipeline.setResult((prev) =>
      prev ? { ...prev, technicalFile: snap.technicalFile } : prev
    );
    pipeline.setSystemName(snap.technicalFile.system_name);
    pipeline.setSystemVersion(snap.technicalFile.system_version);
    pipeline.setProvider(snap.technicalFile.provider);
    pipeline.setIntendedPurpose(snap.technicalFile.intended_purpose);
    pipeline.setSignatureEnvelope(null);
    setNotice(`Restored ${snap.systemName}`);
  };

  const handleSaveWorkspace = () => {
    upsertWorkspace({
      systemName: pipeline.systemName,
      systemVersion: pipeline.systemVersion,
      provider: pipeline.provider,
      intendedPurpose: pipeline.intendedPurpose,
      tracesText: pipeline.tracesText,
      redactIdentifiers: pipeline.redactIdentifiers,
      thresholds: pipeline.thresholds,
      technicalFile: pipeline.result?.technicalFile ?? null,
      risks: pipeline.result?.risks ?? [],
      oversightNotes: pipeline.oversightNotes,
      oversightDecisions: pipeline.oversightDecisions,
      signatureEnvelope: pipeline.signatureEnvelope,
    });
  };

  const handleNewWorkspace = () => {
    clearActiveWorkspace();
    pipeline.setSystemName("New AI System");
    pipeline.setSystemVersion("1.0.0");
    pipeline.setProvider("Cloud Dynasty Labs");
    pipeline.setIntendedPurpose("Describe the AI system's intended purpose and deployment context.");
    pipeline.setTracesText("");
    pipeline.setFormatHint("");
    pipeline.setOversightNotes({});
    pipeline.setOversightDecisions({});
    pipeline.setSignatureEnvelope(null);
    setView("pipeline");
    setNotice("Started new local AI system workspace");
  };

  const handleSelectWorkspace = async (id: string) => {
    const ws = workspaces.find((w) => w.id === id);
    if (!ws) return;
    selectActiveWorkspaceId(ws.id);
    pipeline.setSystemName(ws.systemName);
    pipeline.setSystemVersion(ws.systemVersion);
    pipeline.setProvider(ws.provider);
    pipeline.setIntendedPurpose(ws.intendedPurpose);
    pipeline.setTracesText(ws.tracesText);
    pipeline.setRedactIdentifiers(ws.redactIdentifiers);
    pipeline.setThresholds(ws.thresholds);
    pipeline.setOversightNotes(ws.oversightNotes ?? {});
    pipeline.setOversightDecisions(ws.oversightDecisions ?? {});
    pipeline.setSignatureEnvelope(ws.signatureEnvelope ?? null);

    if (ws.tracesText.trim()) {
      await pipeline.runGenerate({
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
      pipeline.setResult((prev) =>
        prev ? { ...prev, technicalFile: ws.technicalFile!, risks: ws.risks } : prev
      );
    }
    setNotice(`Loaded workspace "${ws.systemName}"`);
  };

  const navItems: Array<{ id: WorkspaceView; label: string }> = [
    { id: "overview", label: "Overview" },
    { id: "pipeline", label: "Pipeline" },
    { id: "evidence", label: "Evidence" },
    { id: "risk", label: "Risk" },
    { id: "file", label: "Annex IV" },
  ];

  const primaryExports = EXPORT_ITEMS.filter((i) => i.group === "primary");
  const csvExports = EXPORT_ITEMS.filter((i) => i.group === "csv");

  const renderExportIcon = (kind: "pdf" | "docx" | "doc" | "json" | "csv") => {
    if (kind === "json") return <FileCode2 className="h-3.5 w-3.5 text-cd-platinum" />;
    if (kind === "docx") return <FileSpreadsheet className="h-3.5 w-3.5 text-cd-gold" />;
    if (kind === "csv") return <FileSpreadsheet className="h-3.5 w-3.5 text-cd-platinum" />;
    return (
      <FileText
        className={`h-3.5 w-3.5 ${kind === "pdf" ? "text-cd-gold" : "text-cd-platinum"}`}
      />
    );
  };

  const { result } = pipeline;

  return (
    <div className="cd-celestial-canvas flex min-h-screen flex-col text-cd-ivory">
      <CelestialScrollProgress />

      {/* Strict 3-zone Top Bar Contract — Transparent Midnight Glass */}
      <header className="cd-header-glass sticky top-0 z-30">
        <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-8 px-6 py-4">
          <button
            type="button"
            onClick={() => setView("overview")}
            className="inline-flex items-center gap-2.5 text-cd-ivory whitespace-nowrap shrink-0 transition-opacity hover:opacity-85"
          >
            <CloudDynastyEmblem size={24} className="text-cd-silver" />
            <span className="cd-wordmark-platinum font-heading text-lg font-semibold tracking-[0.14em] uppercase">
              Cloud Dynasty
            </span>
          </button>

          <nav
            aria-label="Primary workspace navigation"
            className="flex items-center gap-7 overflow-x-auto"
          >
            {navItems.map((item) => {
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-active={active ? "true" : "false"}
                  onClick={() => {
                    if (item.id === "evidence") setEvidenceFilter("");
                    if (item.id === "file") setFocusedSectionId(undefined);
                    setView(item.id);
                  }}
                  className={`cd-nav-link py-1.5 text-[13px] font-medium whitespace-nowrap shrink-0 ${
                    active ? "text-cd-ivory" : "text-cd-platinum hover:text-cd-ivory"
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
              className="cd-btn-gold inline-flex items-center gap-1.5 px-4 py-2 text-xs whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" strokeWidth={1.6} />
              {exporting ? `Exporting ${exporting.toUpperCase()}...` : "Export Packet"}
              <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.6} />
            </button>

            {exportMenuOpen && (
              <div className="cd-glass absolute right-0 mt-2.5 w-60 overflow-hidden py-1.5">
                {primaryExports.map((item) => (
                  <button
                    key={item.format}
                    type="button"
                    onClick={() => void handleExport(item.format)}
                    className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory transition-colors hover:bg-cd-elevated/80 hover:text-cd-gold"
                  >
                    {renderExportIcon(item.kind)}
                    {item.label}
                  </button>
                ))}
                <div className="my-1 border-t border-cd-border/70" role="separator" />
                {csvExports.map((item) => (
                  <button
                    key={item.format}
                    type="button"
                    onClick={() => void handleExport(item.format)}
                    className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory transition-colors hover:bg-cd-elevated/80 hover:text-cd-gold"
                  >
                    {renderExportIcon(item.kind)}
                    {item.label}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1440px] flex-1 px-6 py-10">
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
                signatureEnvelope={pipeline.signatureEnvelope}
                onSaveWorkspace={handleSaveWorkspace}
                onNewWorkspace={handleNewWorkspace}
                onSelectWorkspace={(id) => void handleSelectWorkspace(id)}
                onDeleteWorkspace={deleteWorkspace}
                onExportWorkspaces={exportWorkspaces}
                onImportWorkspaces={(file) => void importWorkspaces(file)}
                onUpdateSignature={pipeline.setSignatureEnvelope}
                onSaveSnapshot={handleSaveSnapshot}
                onRestoreSnapshot={handleRestoreSnapshot}
                onDeleteSnapshot={(id) =>
                  persistSnapshots(snapshots.filter((s) => s.id !== id))
                }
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
                systemName={pipeline.systemName}
                systemVersion={pipeline.systemVersion}
                provider={pipeline.provider}
                intendedPurpose={pipeline.intendedPurpose}
                tracesText={pipeline.tracesText}
                formatHint={pipeline.formatHint}
                redactIdentifiers={pipeline.redactIdentifiers}
                loading={pipeline.loading}
                error={error}
                presets={pipeline.presets}
                activePresetId={pipeline.activePresetId}
                policyRules={result.policyRules}
                ingestionReport={result.ingestionReport}
                events={result.events}
                onChangeMeta={(field, value) => {
                  if (field === "systemName") pipeline.setSystemName(value);
                  if (field === "systemVersion") pipeline.setSystemVersion(value);
                  if (field === "provider") pipeline.setProvider(value);
                  if (field === "intendedPurpose") pipeline.setIntendedPurpose(value);
                }}
                onChangeTraces={pipeline.setTracesText}
                onChangeFormatHint={pipeline.setFormatHint}
                onToggleRedact={pipeline.setRedactIdentifiers}
                onSelectPreset={(id) => void pipeline.handleSelectPreset(id)}
                onUploadFile={(file) => void pipeline.handleUploadFile(file)}
                onGenerate={() => void pipeline.runGenerate({ switchToOverview: true })}
              />
            )}

            {view === "evidence" && (
              <EvidenceView
                key={evidenceFilter || "all-evidence"}
                technicalFile={result.technicalFile}
                events={result.events}
                mappings={result.mappings}
                oversightNotes={pipeline.oversightNotes}
                oversightDecisions={pipeline.oversightDecisions}
                onUpdateOversightNote={(eventId, note) =>
                  pipeline.setOversightNotes((prev) => ({ ...prev, [eventId]: note }))
                }
                onRecordOversightDecision={pipeline.handleRecordOversightDecision}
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
                thresholds={pipeline.thresholds}
                applyingThresholds={pipeline.loading}
                onUpdateRisk={pipeline.handleUpdateRisk}
                onAddRisk={pipeline.handleAddRisk}
                onApplyThresholds={(nextThresholds) => {
                  pipeline.setThresholds(nextThresholds);
                  void pipeline.runGenerate({ thresholds: nextThresholds });
                  setNotice("Updated analytics alert thresholds");
                }}
              />
            )}

            {view === "file" && (
              <TechnicalFileView
                technicalFile={result.technicalFile}
                markdown={pipeline.liveMarkdown}
                initialSectionId={focusedSectionId}
                onUpdateSection={pipeline.handleUpdateSection}
              />
            )}
          </>
        )}
      </main>

      <footer className="mt-16 border-t border-cd-border/70 bg-cd-midnight/50">
        <div className="mx-auto max-w-[1440px] px-6 py-12">
          <div className="flex flex-col items-start justify-between gap-8 border-b border-cd-border/60 pb-10 md:flex-row md:items-end">
            <div className="space-y-2.5">
              <div className="flex items-center gap-3">
                <CloudDynastyEmblem size={28} animated={false} className="text-cd-silver" />
                <span className="font-mono text-[11px] tracking-[0.24em] text-cd-gold uppercase">
                  Techfile Builder · The Dynasty Manifesto
                </span>
              </div>
              <div className="cd-wordmark-platinum font-heading text-4xl font-semibold tracking-[0.14em] uppercase sm:text-5xl lg:text-6xl">
                Cloud Dynasty
              </div>
              <p className="font-display text-lg italic text-cd-silver sm:text-xl">
                Beyond Boundaries, Beyond Time.
              </p>
            </div>

            <div className="flex flex-col items-start gap-4 md:items-end">
              <p className="font-mono text-[11px] tracking-[0.14em] text-cd-platinum uppercase">
                Built on Vision · United by Purpose · Defined by Infinity
              </p>
              <button
                type="button"
                onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
                aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                className="cd-btn-metallic inline-flex shrink-0 items-center gap-2 px-3.5 py-2 text-xs font-medium whitespace-nowrap"
              >
                {theme === "dark" ? (
                  <>
                    <Sun className="h-3.5 w-3.5 text-cd-gold" strokeWidth={1.6} />
                    Enter Light Realm
                  </>
                ) : (
                  <>
                    <Moon className="h-3.5 w-3.5 text-cd-gold" strokeWidth={1.6} />
                    Enter Infinite Black
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="flex flex-col justify-between gap-3 pt-6 text-xs text-cd-muted sm:flex-row sm:items-center">
            <span>Infinite Possibilities, One Eternal Dynasty.</span>
            <span className="max-w-xl sm:text-right">
              Generates a structured EU AI Act Article 11 / Annex IV starting point from runtime
              traces; does not constitute legal advice or a signed declaration of conformity.
            </span>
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
