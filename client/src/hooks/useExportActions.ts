/**
 * Extracted export action hook handling all 9 TECHFILE BUILDER export formats
 * (including standalone risk-pdf and audit-pdf presets).
 */

import { useState } from "react";
import type { OversightDecisionRecord, RiskItem, TechnicalFile } from "../../../src/techfile/models";
import { formatOversightNotesForExport } from "../workspaceStore";

export type ExportFormat =
  | "pdf"
  | "pdfa"
  | "risk-pdf"
  | "audit-pdf"
  | "docx"
  | "md"
  | "json"
  | "csv"
  | "risks-csv"
  | "gaps-csv";

const EXPORT_FALLBACK_FILENAMES: Record<ExportFormat, (fileId: string) => string> = {
  pdf: (id) => `${id}_technical_file.pdf`,
  pdfa: (id) => `${id}_technical_file_pdfa2b.pdf`,
  "risk-pdf": (id) => `${id}_risk_assessment.pdf`,
  "audit-pdf": (id) => `${id}_audit_trail.pdf`,
  docx: (id) => `${id}_technical_file.docx`,
  md: (id) => `${id}_technical_file.md`,
  json: (id) => `${id}_technical_file.json`,
  csv: (id) => `${id}_evidence.csv`,
  "risks-csv": (id) => `${id}_risk_register.csv`,
  "gaps-csv": (id) => `${id}_compliance_gaps.csv`,
};

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

interface UseExportActionsOptions {
  technicalFile: TechnicalFile | null;
  risks: RiskItem[];
  oversightNotes: Record<string, string>;
  oversightDecisions: Record<string, OversightDecisionRecord>;
  onNotice: (msg: string) => void;
  onError: (msg: string | null) => void;
  onCloseMenu: () => void;
}

export function useExportActions({
  technicalFile,
  risks,
  oversightNotes,
  oversightDecisions,
  onNotice,
  onError,
  onCloseMenu,
}: UseExportActionsOptions) {
  const [exporting, setExporting] = useState<string | null>(null);

  const handleExport = async (format: ExportFormat) => {
    if (!technicalFile) return;
    onCloseMenu();
    setExporting(format);
    onError(null);
    try {
      const mergedOversightNotes = formatOversightNotesForExport(
        oversightNotes,
        oversightDecisions
      );
      const res = await fetch(`/api/v1/export/${format}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          technicalFile,
          risks,
          oversightNotes: mergedOversightNotes,
        }),
      });
      if (!res.ok) throw new Error(`Export ${format.toUpperCase()} failed`);
      const disposition = res.headers.get("Content-Disposition") ?? "";
      const filenameMatch = /filename="?([^";]+)"?/i.exec(disposition);
      const downloadName =
        filenameMatch?.[1] ?? EXPORT_FALLBACK_FILENAMES[format](technicalFile.file_id);
      const blob = await res.blob();
      triggerBlobDownload(blob, downloadName);
      onNotice(`Exported ${format.toUpperCase()} report`);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Export failed");
    } finally {
      setExporting(null);
    }
  };

  return { exporting, handleExport };
}
