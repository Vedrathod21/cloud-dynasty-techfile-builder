/**
 * Shared Cloud Dynasty palette constants, CSV/DOCX formatting helpers,
 * and PDF page stamping utilities used across report modules.
 */

import { TextRun } from "docx";
import type { RiskItem } from "../models";

export const CD_BLACK = "#030509";
export const CD_MIDNIGHT = "#080F1D";
export const CD_SURFACE = "#101827";
export const CD_IVORY = "#F4F3EF";
export const CD_SILVER = "#D9E0E8";
export const CD_PLATINUM = "#AAB7C8";
export const CD_GOLD = "#C8A96B";
export const CD_BLUE = "#315D91";
export const CD_VIOLET = "#6550A0";
export const CD_BORDER = "#252F3D";

export interface ReportExportOptions {
  risks?: RiskItem[];
  oversightNotes?: Record<string, string>;
}

/**
 * RFC-4180 CSV cell escaping with formula-injection protection
 * (neutralizes leading =, +, -, @, tab, or CR in spreadsheet apps).
 */
export function escapeCsvCell(value: unknown): string {
  let s = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function toCsv(headers: string[], rows: unknown[][]): string {
  const lines = [headers.map(escapeCsvCell).join(",")];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(","));
  }
  return lines.join("\r\n");
}

export function parseBoldRuns(text: string, color?: string, size = 20): TextRun[] {
  const parts = text.split(/(\*\*[^*]+\*\*)/g);
  return parts
    .filter((p) => p.length > 0)
    .map((part) => {
      if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
        return new TextRun({
          text: part.slice(2, -2),
          bold: true,
          size,
          color,
          font: "Calibri",
        });
      }
      return new TextRun({ text: part, size, color, font: "Calibri" });
    });
}

/**
 * Stamps running header and "Page X of Y" footer onto buffered PDFKit pages.
 * Temporarily zeroes top/bottom margins with lineBreak: false to avoid spurious blank pages.
 */
export function stampPdfHeadersAndFooters(
  doc: PDFKit.PDFDocument,
  headerText: string,
  startPageIndex = 1,
  fontName = "Helvetica"
): void {
  const range = doc.bufferedPageRange();
  const totalPages = range.count;
  for (let i = startPageIndex; i < totalPages; i += 1) {
    doc.switchToPage(range.start + i);
    const prevTop = doc.page.margins.top;
    const prevBottom = doc.page.margins.bottom;
    doc.page.margins.top = 0;
    doc.page.margins.bottom = 0;
    doc
      .font(fontName)
      .fontSize(7.5)
      .fillColor("#777777")
      .text(headerText, 50, 24, {
        align: "right",
        width: doc.page.width - 100,
        lineBreak: false,
      });
    doc
      .font(fontName)
      .fontSize(7.5)
      .fillColor("#777777")
      .text(`Page ${i + 1} of ${totalPages}`, 50, doc.page.height - 32, {
        align: "center",
        width: doc.page.width - 100,
        lineBreak: false,
      });
    doc.page.margins.top = prevTop;
    doc.page.margins.bottom = prevBottom;
  }
}
