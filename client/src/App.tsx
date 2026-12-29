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
    { id: "pipeline", label: "Trace Pipeline" },
    { id: "evidence", label: "Evidence" },
    { id: "risk", label: "Risk & Analytics" },
    { id: "file", label: "Annex IV File" },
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
                {primaryExports.map((item) => (
                  <button
                    key={item.format}
                    type="button"
                    onClick={() => void handleExport(item.format)}
                    className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
                  >
                    {renderExportIcon(item.kind)}
                    {item.label}
                  </button>
                ))}
                <div className="my-1 border-t border-cd-border" role="separator" />
                {csvExports.map((item) => (
                  <button
                    key={item.format}
                    type="button"
                    onClick={() => void handleExport(item.format)}
                    className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-cd-ivory hover:bg-cd-elevated hover:text-cd-gold"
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
