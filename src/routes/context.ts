import { AIActMapper } from "../techfile/mapper";
import { TechnicalFileGenerator } from "../techfile/generator";
import { ReportBuilder } from "../techfile/report";
import { evaluateAllFrameworks } from "../techfile/frameworks/index";
import { buildInitialRiskRegister } from "../techfile/risk";
import { buildAnalytics } from "../techfile/analytics";
import { sanitizeDownloadFilename } from "../techfile/validation";
import { ExportJobQueue } from "../techfile/jobQueue";
import type { RateLimitStore } from "../techfile/rateLimiter";
import type {
  AIActMapping,
  AnalyticsSummary,
  ArticleCoverageRow,
  FrameworkSummary,
  IngestionReport,
  PolicyRuleDescriptor,
  RiskItem,
  TechnicalFile,
  TraceEvent,
} from "../techfile/models";

export interface BundleBuildMeta {
  systemName: string;
  systemVersion: string;
  provider: string;
  intendedPurpose: string;
  redactIdentifiers: boolean;
  thresholds?: {
    maxErrorRate?: number;
    maxLatencyMs?: number;
    minConfidence?: number;
    maxRiskFlags?: number;
  };
}

export interface GeneratedBundle {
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

export interface RenderedExportArtifact {
  buffer: Buffer;
  filename: string;
  contentType: string;
}

export interface RouteContext {
  appVersion: string;
  generatedFiles: Map<string, TechnicalFile>;
  exportJobQueue: ExportJobQueue;
  rateLimitStore: RateLimitStore;
  rateLimitConfiguredMode: string;
  rateLimitWarning?: string;
  buildBundle: (
    events: TraceEvent[],
    ingestionReport: IngestionReport,
    meta: BundleBuildMeta
  ) => GeneratedBundle;
  renderExportArtifact: (
    format: string,
    tf: TechnicalFile,
    risks: RiskItem[],
    oversightNotes: Record<string, string>
  ) => Promise<RenderedExportArtifact | null>;
}

export function createRouteContext(params: {
  appVersion: string;
  rateLimitStore: RateLimitStore;
  rateLimitConfiguredMode: string;
  rateLimitWarning?: string;
}): RouteContext {
  const generatedFiles = new Map<string, TechnicalFile>();
  const exportJobQueue = new ExportJobQueue();

  function buildBundle(
    events: TraceEvent[],
    ingestionReport: IngestionReport,
    meta: BundleBuildMeta
  ): GeneratedBundle {
    const mapper = new AIActMapper();
    const mappings = mapper.mapBatch(events);
    const articleCoverage = mapper.buildArticleCoverage(mappings);
    const policyRules = mapper.getPolicyRules();
    const frameworks = evaluateAllFrameworks(events);
    const risks = buildInitialRiskRegister(events);
    const analytics = buildAnalytics(events, meta.thresholds);

    const generator = new TechnicalFileGenerator(
      meta.systemName,
      meta.systemVersion,
      meta.provider,
      meta.intendedPurpose
    );

    const technicalFile = generator.generate(events, null, null, {
      redacted: meta.redactIdentifiers,
    });
    generatedFiles.set(technicalFile.file_id, technicalFile);

    if (generatedFiles.size > 50) {
      const oldestKey = generatedFiles.keys().next().value;
      if (oldestKey) generatedFiles.delete(oldestKey);
    }

    const rb = new ReportBuilder(technicalFile);

    return {
      technicalFile,
      events,
      mappings,
      articleCoverage,
      policyRules,
      ingestionReport,
      frameworks,
      risks,
      analytics,
      markdown: rb.toMarkdown(),
    };
  }

  async function renderExportArtifact(
    format: string,
    tf: TechnicalFile,
    risks: RiskItem[],
    oversightNotes: Record<string, string>
  ): Promise<RenderedExportArtifact | null> {
    const rb = new ReportBuilder(tf, { risks, oversightNotes });
    const baseName = sanitizeDownloadFilename(tf.file_id);
    switch (format) {
      case "md":
        return {
          buffer: Buffer.from(rb.toMarkdown(), "utf-8"),
          filename: `${baseName}_technical_file.md`,
          contentType: "text/markdown; charset=utf-8",
        };
      case "json":
        return {
          buffer: Buffer.from(rb.toJson(), "utf-8"),
          filename: `${baseName}_technical_file.json`,
          contentType: "application/json; charset=utf-8",
        };
      case "csv":
        return {
          buffer: Buffer.from(rb.toEvidenceCsv(), "utf-8"),
          filename: `${baseName}_evidence.csv`,
          contentType: "text/csv; charset=utf-8",
        };
      case "risks-csv":
        return {
          buffer: Buffer.from(rb.toRisksCsv(), "utf-8"),
          filename: `${baseName}_risk_register.csv`,
          contentType: "text/csv; charset=utf-8",
        };
      case "gaps-csv":
        return {
          buffer: Buffer.from(rb.toGapsCsv(), "utf-8"),
          filename: `${baseName}_compliance_gaps.csv`,
          contentType: "text/csv; charset=utf-8",
        };
      case "docx":
        return {
          buffer: await rb.toDocxBuffer(),
          filename: `${baseName}_technical_file.docx`,
          contentType:
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        };
      case "pdf":
        return {
          buffer: await rb.toPdfBuffer(),
          filename: `${baseName}_technical_file.pdf`,
          contentType: "application/pdf",
        };
      case "pdfa":
        return {
          buffer: await rb.toPdfABuffer(),
          filename: `${baseName}_technical_file_pdfa2b.pdf`,
          contentType: "application/pdf",
        };
      case "risk-pdf":
        return {
          buffer: await rb.toRiskPdfBuffer(),
          filename: `${baseName}_risk_assessment.pdf`,
          contentType: "application/pdf",
        };
      case "audit-pdf":
        return {
          buffer: await rb.toAuditPdfBuffer(),
          filename: `${baseName}_audit_trail.pdf`,
          contentType: "application/pdf",
        };
      default:
        return null;
    }
  }

  return {
    appVersion: params.appVersion,
    generatedFiles,
    exportJobQueue,
    rateLimitStore: params.rateLimitStore,
    rateLimitConfiguredMode: params.rateLimitConfiguredMode,
    rateLimitWarning: params.rateLimitWarning,
    buildBundle,
    renderExportArtifact,
  };
}
