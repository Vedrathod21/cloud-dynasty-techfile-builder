/**
 * Report builder 2.0 facade — preserves all existing exports while delegating
 * rendering to modular format files under src/techfile/reports/.
 */

import type { RiskItem, TechnicalFile } from "./models";
import { buildEvidenceCsv, buildGapsCsv, buildRisksCsv } from "./reports/csv";
import { buildDocxBuffer } from "./reports/docx";
import { escapeCsvCell, type ReportExportOptions } from "./reports/helpers";
import { buildJson } from "./reports/json";
import { buildMarkdown } from "./reports/markdown";
import { buildPdfBuffer } from "./reports/pdf";
import { buildPdfABuffer } from "./reports/pdfa";
import { buildAuditTrailPdfBuffer, buildRiskAssessmentPdfBuffer } from "./reports/presets";

export {
  CD_BLACK,
  CD_BLUE,
  CD_BORDER,
  CD_GOLD,
  CD_IVORY,
  CD_MIDNIGHT,
  CD_PLATINUM,
  CD_SILVER,
  CD_SURFACE,
  CD_VIOLET,
  escapeCsvCell,
  type ReportExportOptions,
} from "./reports/helpers";

export class ReportBuilder {
  private tf: TechnicalFile;
  private risks: RiskItem[];
  private oversightNotes: Record<string, string>;

  constructor(technicalFile: TechnicalFile, options?: ReportExportOptions) {
    this.tf = technicalFile;
    this.risks = Array.isArray(options?.risks) ? options.risks : [];
    this.oversightNotes =
      options?.oversightNotes && typeof options.oversightNotes === "object"
        ? options.oversightNotes
        : {};
  }

  toEvidenceCsv(): string {
    return buildEvidenceCsv(this.tf);
  }

  toRisksCsv(): string {
    return buildRisksCsv(this.risks);
  }

  toGapsCsv(): string {
    return buildGapsCsv(this.tf);
  }

  toMarkdown(): string {
    return buildMarkdown(this.tf, this.risks, this.oversightNotes);
  }

  toJson(): string {
    return buildJson(this.tf, this.risks, this.oversightNotes);
  }

  async toDocxBuffer(): Promise<Buffer> {
    return buildDocxBuffer(this.tf, this.risks, this.oversightNotes);
  }

  async toPdfBuffer(): Promise<Buffer> {
    return buildPdfBuffer(this.tf, this.risks, this.oversightNotes);
  }

  async toPdfABuffer(): Promise<Buffer> {
    return buildPdfABuffer(this.tf, this.risks, this.oversightNotes);
  }

  async toRiskPdfBuffer(): Promise<Buffer> {
    return buildRiskAssessmentPdfBuffer(this.tf, this.risks);
  }

  async toAuditPdfBuffer(): Promise<Buffer> {
    return buildAuditTrailPdfBuffer(this.tf, this.oversightNotes);
  }
}
