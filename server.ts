import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { TraceParser } from "./src/techfile/parser";
import { ingestTraceStream } from "./src/techfile/streaming";
import { AIActMapper } from "./src/techfile/mapper";
import { TechnicalFileGenerator } from "./src/techfile/generator";
import { ReportBuilder } from "./src/techfile/report";
import { verifyEvidencePacket } from "./src/techfile/integrity";
import {
  getActivePublicKeyInfo,
  signEvidenceManifest,
  verifyEvidenceManifestSignature,
  type DetachedSignatureEnvelope,
} from "./src/techfile/signing";
import { buildApiDocsHtml, buildOpenApiSpec } from "./src/techfile/openapi";
import { evaluateAllFrameworks } from "./src/techfile/frameworks/index";
import { buildInitialRiskRegister } from "./src/techfile/risk";
import { buildAnalytics } from "./src/techfile/analytics";
import { diffRulePacks, validateRulePack } from "./src/techfile/rulePacks";
import { compareBatchSnapshots, extractSnapshotFromTechnicalFile } from "./src/techfile/drift";
import {
  getActiveSigningProviderStatus,
  signEvidenceManifestWithProvider,
} from "./src/techfile/kms";
import {
  createDefaultRateLimitStore,
  createDistributedRateLimiter,
} from "./src/techfile/rateLimiter";
import { parseOtlpJsonToEvents, verifyWebhookRequestAuth } from "./src/techfile/connectors";
import { ExportJobQueue } from "./src/techfile/jobQueue";
import {
  MAX_ZIP_BASE64_BYTES,
  sanitizeDownloadFilename,
  sanitizeString,
  validateEvidencePacketPayload,
  validateGenerateBody,
  validateOversightNotesPayload,
  validateRisksPayload,
  validateTechnicalFilePayload,
} from "./src/techfile/validation";
import type {
  EvidencePacket,
  IngestionReport,
  RiskItem,
  TechnicalFile,
  TraceEvent,
} from "./src/techfile/models";

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const APP_VERSION = "2.1.0";

function parseTrustProxySetting(): boolean | number {
  const raw = process.env.TRUST_PROXY;
  if (!raw || raw.trim() === "") return 1;
  if (raw === "true") return true;
  if (raw === "false") return false;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : 1;
}

export interface CreateAppOptions {
  isProduction?: boolean;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
}

export async function createApp(options: CreateAppOptions = {}) {
  const isProduction = options.isProduction ?? process.env.NODE_ENV === "production";
  const generatedFiles = new Map<string, TechnicalFile>();

  function buildBundle(
    events: TraceEvent[],
    ingestionReport: IngestionReport,
    meta: {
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
  ) {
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

  const exportJobQueue = new ExportJobQueue();

  async function renderExportArtifact(
    format: string,
    tf: TechnicalFile,
    risks: RiskItem[],
    oversightNotes: Record<string, string>
  ): Promise<{ buffer: Buffer; filename: string; contentType: string } | null> {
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
          contentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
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

  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", parseTrustProxySetting());

  // Parse JSON for all routes except raw streaming trace uploads (/ingest-stream)
  // Capture exact raw body bytes for HMAC-SHA256 webhook verification.
  const jsonParser = express.json({
    limit: "12mb",
    verify: (req, _res, buf) => {
      (req as express.Request & { rawBody?: string }).rawBody = buf.toString("utf-8");
    },
  });
  app.use((req, res, next) => {
    if (req.path.endsWith("/ingest-stream")) {
      next();
      return;
    }
    jsonParser(req, res, next);
  });

  const { store: rateLimitStore, configuredMode: rateLimitConfiguredMode, warning: rateLimitWarning } =
    createDefaultRateLimitStore();
  const apiLimiter = createDistributedRateLimiter(
    rateLimitStore,
    options.rateLimitMax ?? 120,
    options.rateLimitWindowMs ?? 60_000
  );

  // Shared router mounted at both /api/v1 (versioned) and /api (backward-compatible alias)
  const apiRouter = express.Router();
  apiRouter.use(apiLimiter);

  apiRouter.get("/health", (_req, res) => {
    const keyInfo = getActivePublicKeyInfo();
    res.json({
      status: "ok",
      version: APP_VERSION,
      signing_key: {
        algorithm: keyInfo.algorithm,
        key_id: keyInfo.key_id,
        key_source: keyInfo.key_source,
        fingerprint_sha256: keyInfo.fingerprint_sha256,
      },
    });
  });

  apiRouter.get("/enterprise/status", (_req, res) => {
    res.json({
      version: APP_VERSION,
      signing_provider: getActiveSigningProviderStatus(),
      rate_limiter: {
        mode: rateLimitStore.mode,
        configured_mode: rateLimitConfiguredMode,
        ...(rateLimitWarning ? { warning: rateLimitWarning } : {}),
      },
      webhooks: {
        secret_configured: Boolean(process.env.TECHFILE_WEBHOOK_SECRET?.trim()),
        endpoints: ["/api/v1/ingest-otel", "/api/v1/ingest-siem"],
        auth_methods: ["Authorization: Bearer", "X-Techfile-Signature (HMAC-SHA256)"],
      },
      job_queue: exportJobQueue.getStats(),
      archival_exports: ["pdfa (PDF/A-2b XMP metadata profile)"],
    });
  });

  apiRouter.get("/openapi.json", (_req, res) => {
    res.json(buildOpenApiSpec());
  });

  apiRouter.get("/docs", (_req, res) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.send(buildApiDocsHtml());
  });

  apiRouter.get("/signing/public-key", (_req, res) => {
    res.json(getActivePublicKeyInfo());
  });

  apiRouter.get("/sample", async (_req, res) => {
    try {
      const samplePath = path.resolve(process.cwd(), "samples/sample_traces.jsonl");
      const content = await fs.readFile(samplePath, "utf-8");
      res.json({
        tracesText: content,
        defaults: {
          systemName: "Demo High-Risk AI System",
          systemVersion: "1.0.0",
          provider: "Cloud Dynasty Labs",
          intendedPurpose:
            "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
        },
      });
    } catch {
      res.status(500).json({ error: "Failed to load sample traces." });
    }
  });

  apiRouter.get("/frameworks", (_req, res) => {
    res.json({
      frameworks: evaluateAllFrameworks([]).map((f) => ({
        framework_id: f.framework_id,
        framework_name: f.framework_name,
        version: f.version,
        source_ref: f.source_ref,
        control_count: f.controls.length,
        disclaimer: f.disclaimer,
      })),
    });
  });

  apiRouter.post("/generate", (req, res) => {
    const validated = validateGenerateBody(req.body);
    if (!validated.ok) {
      res.status(400).json({ error: validated.error });
      return;
    }

    try {
      const d = validated.data;
      const parser = new TraceParser();
      const { events, report } = parser.ingestText(d.tracesText, d.sourceName, {
        redactIdentifiers: d.redactIdentifiers,
        formatHint: d.formatHint,
      });
      res.json(buildBundle(events, report, d));
    } catch {
      res.status(500).json({ error: "Failed to process traces and build technical file." });
    }
  });

  apiRouter.post("/ingest-stream", async (req, res) => {
    try {
      const formatParam = String(req.query.format ?? "jsonl").toLowerCase();
      const format: "jsonl" | "csv" = formatParam === "csv" ? "csv" : "jsonl";
      const redactIdentifiers = String(req.query.redact ?? "true") !== "false";
      const sourceName = sanitizeString(req.query.sourceName, `stream.${format}`, 80);

      const { events, report, bytesRead, truncated } = await ingestTraceStream(req, {
        format,
        sourceName,
        redactIdentifiers,
      });

      const bundle = buildBundle(events, report, {
        systemName: sanitizeString(req.query.systemName, "Streamed AI System", 160),
        systemVersion: sanitizeString(req.query.systemVersion, "1.0.0", 48),
        provider: sanitizeString(req.query.provider, "Cloud Dynasty Labs", 160),
        intendedPurpose: sanitizeString(
          req.query.intendedPurpose,
          "Stream-ingested EU AI Act technical documentation draft.",
          1000
        ),
        redactIdentifiers,
      });

      res.json({
        ...bundle,
        stream_meta: {
          bytes_read: bytesRead,
          truncated,
          format,
        },
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to stream-ingest trace log.";
      const status = /maximum size limit/i.test(msg) ? 413 : 400;
      res.status(status).json({ error: msg });
    }
  });

  apiRouter.post("/ingest-zip", async (req, res) => {
    try {
      const b = (req.body ?? {}) as Record<string, unknown>;
      const zipBase64 = typeof b.zipBase64 === "string" ? b.zipBase64 : "";
      if (!zipBase64) {
        res.status(400).json({ error: "Missing zipBase64 archive payload." });
        return;
      }
      if (zipBase64.length > MAX_ZIP_BASE64_BYTES) {
        res.status(413).json({ error: "ZIP archive exceeds maximum allowed upload size." });
        return;
      }

      const buffer = Buffer.from(zipBase64, "base64");
      const parser = new TraceParser();
      const archiveName = sanitizeDownloadFilename(b.fileName, "archive") + ".zip";
      const redactIdentifiers =
        b.redactIdentifiers === undefined ? true : Boolean(b.redactIdentifiers);
      const { events, report } = await parser.ingestZipBuffer(buffer, archiveName, {
        redactIdentifiers,
      });

      res.json(
        buildBundle(events, report, {
          systemName: sanitizeString(b.systemName, "Demo High-Risk AI System", 160),
          systemVersion: sanitizeString(b.systemVersion, "1.0.0", 48),
          provider: sanitizeString(b.provider, "Cloud Dynasty Labs", 160),
          intendedPurpose: sanitizeString(
            b.intendedPurpose,
            "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
            1000
          ),
          redactIdentifiers,
        })
      );
    } catch (err) {
      const msg =
        err instanceof Error && /ZIP archive|safety limit|files \(limit/.test(err.message)
          ? err.message
          : "Failed to extract and ingest ZIP archive.";
      res.status(400).json({ error: msg });
    }
  });

  apiRouter.post("/verify", (req, res) => {
    try {
      const b = (req.body ?? {}) as Record<string, unknown>;
      let packet: EvidencePacket | undefined;

      if (b.evidencePacket !== undefined) {
        const checked = validateEvidencePacketPayload(b.evidencePacket);
        if (!checked.ok) {
          res.status(checked.status).json({ error: checked.error });
          return;
        }
        packet = checked.packet;
      } else if (typeof b.fileId === "string") {
        packet = generatedFiles.get(b.fileId)?.evidence_packet ?? undefined;
      }

      if (!packet) {
        res
          .status(400)
          .json({ error: "Provide a valid evidencePacket object or stored fileId." });
        return;
      }

      const allowLegacyWithoutChain = b.allowLegacyWithoutChain === true;
      res.json(verifyEvidencePacket(packet, { allowLegacyWithoutChain }));
    } catch {
      res.status(400).json({ error: "Failed to verify evidence packet integrity." });
    }
  });

  apiRouter.post("/sign", async (req, res) => {
    try {
      const b = (req.body ?? {}) as Record<string, unknown>;
      let packet: EvidencePacket | undefined;

      if (b.evidencePacket !== undefined) {
        const checked = validateEvidencePacketPayload(b.evidencePacket);
        if (!checked.ok) {
          res.status(checked.status).json({ error: checked.error });
          return;
        }
        packet = checked.packet;
      } else if (typeof b.fileId === "string") {
        packet = generatedFiles.get(b.fileId)?.evidence_packet ?? undefined;
      }

      if (!packet) {
        res
          .status(400)
          .json({ error: "Provide a valid evidencePacket object or stored fileId to sign." });
        return;
      }

      const envelope = await signEvidenceManifestWithProvider(packet);
      res.json(envelope);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to sign evidence packet manifest.";
      const status = /External KMS/i.test(msg) ? 502 : 500;
      res.status(status).json({ error: msg });
    }
  });

  apiRouter.post("/verify-signature", (req, res) => {
    try {
      const b = (req.body ?? {}) as Record<string, unknown>;
      const checked = validateEvidencePacketPayload(b.evidencePacket);
      if (!checked.ok) {
        res.status(checked.status).json({ error: checked.error });
        return;
      }
      const envelope = b.signatureEnvelope as DetachedSignatureEnvelope | undefined;

      if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
        res
          .status(400)
          .json({ error: "Provide both evidencePacket and signatureEnvelope objects." });
        return;
      }

      res.json(verifyEvidenceManifestSignature(checked.packet, envelope));
    } catch {
      res.status(400).json({ error: "Failed to verify detached Ed25519 signature." });
    }
  });

  apiRouter.post("/export/:format", async (req, res) => {
    try {
      const format = String(req.params.format || "").toLowerCase();
      let tf: TechnicalFile | undefined;

      if (req.body?.technicalFile) {
        if (!validateTechnicalFilePayload(req.body.technicalFile)) {
          res.status(400).json({ error: "Invalid technicalFile payload structure." });
          return;
        }
        tf = req.body.technicalFile as unknown as TechnicalFile;
      } else if (typeof req.body?.fileId === "string") {
        tf = generatedFiles.get(req.body.fileId);
      }

      if (!tf) {
        res.status(400).json({ error: "Missing technicalFile payload or fileId." });
        return;
      }

      const risksValidation = validateRisksPayload(req.body?.risks);
      if (!risksValidation.ok) {
        res.status(400).json({ error: risksValidation.error });
        return;
      }

      const notesValidation = validateOversightNotesPayload(req.body?.oversightNotes);
      if (!notesValidation.ok) {
        res.status(400).json({ error: notesValidation.error });
        return;
      }

      const rb = new ReportBuilder(tf, {
        risks: risksValidation.risks,
        oversightNotes: notesValidation.notes,
      });
      const baseName = sanitizeDownloadFilename(tf.file_id);

      if (format === "md") {
        res.setHeader("Content-Type", "text/markdown; charset=utf-8");
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_technical_file.md"`
        );
        res.send(rb.toMarkdown());
        return;
      }

      if (format === "json") {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_technical_file.json"`
        );
        res.send(rb.toJson());
        return;
      }

      if (format === "csv") {
        res.setHeader("Content-Type", "text/csv; charset=utf-8");
        res.setHeader("Content-Disposition", `attachment; filename="${baseName}_evidence.csv"`);
        res.send(rb.toEvidenceCsv());
        return;
      }

      if (format === "risks-csv") {
        res.setHeader("Content-Type", "text/csv; charset=utf-8");
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_risk_register.csv"`
        );
        res.send(rb.toRisksCsv());
        return;
      }

      if (format === "gaps-csv") {
        res.setHeader("Content-Type", "text/csv; charset=utf-8");
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_compliance_gaps.csv"`
        );
        res.send(rb.toGapsCsv());
        return;
      }

      if (format === "docx") {
        const buf = await rb.toDocxBuffer();
        res.setHeader(
          "Content-Type",
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_technical_file.docx"`
        );
        res.send(buf);
        return;
      }

      if (format === "pdf") {
        const buf = await rb.toPdfBuffer();
        res.setHeader("Content-Type", "application/pdf");
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_technical_file.pdf"`
        );
        res.send(buf);
        return;
      }

      if (format === "pdfa") {
        const buf = await rb.toPdfABuffer();
        res.setHeader("Content-Type", "application/pdf");
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_technical_file_pdfa2b.pdf"`
        );
        res.send(buf);
        return;
      }

      if (format === "risk-pdf") {
        const buf = await rb.toRiskPdfBuffer();
        res.setHeader("Content-Type", "application/pdf");
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_risk_assessment.pdf"`
        );
        res.send(buf);
        return;
      }

      if (format === "audit-pdf") {
        const buf = await rb.toAuditPdfBuffer();
        res.setHeader("Content-Type", "application/pdf");
        res.setHeader(
          "Content-Disposition",
          `attachment; filename="${baseName}_audit_trail.pdf"`
        );
        res.send(buf);
        return;
      }

      res
        .status(400)
        .json({ error: `Unsupported export format: ${sanitizeDownloadFilename(format)}` });
    } catch {
      res.status(500).json({ error: "Failed to generate requested export report." });
    }
  });

  apiRouter.post("/ingest-otel", (req, res) => {
    const rawBody = (req as express.Request & { rawBody?: string }).rawBody ?? JSON.stringify(req.body ?? {});
    const auth = verifyWebhookRequestAuth({
      rawBody,
      authorizationHeader: req.header("authorization"),
      signatureHeader: req.header("x-techfile-signature"),
    });
    if (!auth.authorized) {
      res.status(auth.status).json({ error: auth.error });
      return;
    }

    try {
      const redact = String(req.query.redact ?? "true") !== "false";
      const { events, report, truncated } = parseOtlpJsonToEvents(req.body, {
        sourceName: sanitizeString(req.query.sourceName, "otel-otlp", 80),
        redactIdentifiers: redact,
      });
      const bundle = buildBundle(events, report, {
        systemName: sanitizeString(req.query.systemName, "OTel Connected AI System", 160),
        systemVersion: sanitizeString(req.query.systemVersion, "1.0.0", 48),
        provider: sanitizeString(req.query.provider, "Cloud Dynasty Labs", 160),
        intendedPurpose: sanitizeString(
          req.query.intendedPurpose,
          "Live OpenTelemetry OTLP/JSON webhook ingestion for EU AI Act documentation.",
          1000
        ),
        redactIdentifiers: redact,
      });
      res.json({
        ...bundle,
        connector_meta: { connector: "otel_otlp_json", truncated, auth_method: auth.method },
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : "Failed to parse OTLP/JSON webhook payload.",
      });
    }
  });

  apiRouter.post("/ingest-siem", (req, res) => {
    const rawBody = (req as express.Request & { rawBody?: string }).rawBody ?? JSON.stringify(req.body ?? {});
    const auth = verifyWebhookRequestAuth({
      rawBody,
      authorizationHeader: req.header("authorization"),
      signatureHeader: req.header("x-techfile-signature"),
    });
    if (!auth.authorized) {
      res.status(auth.status).json({ error: auth.error });
      return;
    }

    try {
      const payload = req.body;
      const recordsText =
        Array.isArray(payload) || (payload && typeof payload === "object")
          ? JSON.stringify(
              Array.isArray(payload)
                ? payload
                : Array.isArray((payload as Record<string, unknown>).events)
                ? (payload as Record<string, unknown>).events
                : [payload]
            )
          : "";
      if (!recordsText) {
        res.status(400).json({ error: "SIEM payload must be a JSON object or events array." });
        return;
      }
      const redact = String(req.query.redact ?? "true") !== "false";
      const parser = new TraceParser();
      const { events, report } = parser.ingestText(
        recordsText,
        sanitizeString(req.query.sourceName, "siem-webhook.json", 80),
        { redactIdentifiers: redact, formatHint: "json" }
      );
      const bundle = buildBundle(events, report, {
        systemName: sanitizeString(req.query.systemName, "SIEM Connected AI System", 160),
        systemVersion: sanitizeString(req.query.systemVersion, "1.0.0", 48),
        provider: sanitizeString(req.query.provider, "Cloud Dynasty Labs", 160),
        intendedPurpose: sanitizeString(
          req.query.intendedPurpose,
          "Live SIEM webhook ingestion for EU AI Act documentation.",
          1000
        ),
        redactIdentifiers: redact,
      });
      res.json({
        ...bundle,
        connector_meta: { connector: "siem_json_webhook", auth_method: auth.method },
      });
    } catch {
      res.status(400).json({ error: "Failed to ingest SIEM webhook payload." });
    }
  });

  apiRouter.post("/jobs/export/:format", (req, res) => {
    const format = String(req.params.format || "").toLowerCase();
    const supported = new Set([
      "md",
      "json",
      "csv",
      "risks-csv",
      "gaps-csv",
      "docx",
      "pdf",
      "pdfa",
      "risk-pdf",
      "audit-pdf",
    ]);
    if (!supported.has(format)) {
      res.status(400).json({ error: `Unsupported export format: ${sanitizeDownloadFilename(format)}` });
      return;
    }

    let tf: TechnicalFile | undefined;
    if (req.body?.technicalFile) {
      if (!validateTechnicalFilePayload(req.body.technicalFile)) {
        res.status(400).json({ error: "Invalid technicalFile payload structure." });
        return;
      }
      tf = req.body.technicalFile as unknown as TechnicalFile;
    } else if (typeof req.body?.fileId === "string") {
      tf = generatedFiles.get(req.body.fileId);
    }
    if (!tf) {
      res.status(400).json({ error: "Missing technicalFile payload or fileId." });
      return;
    }
    const risksValidation = validateRisksPayload(req.body?.risks);
    if (!risksValidation.ok) {
      res.status(400).json({ error: risksValidation.error });
      return;
    }
    const notesValidation = validateOversightNotesPayload(req.body?.oversightNotes);
    if (!notesValidation.ok) {
      res.status(400).json({ error: notesValidation.error });
      return;
    }

    const fileRef = tf;
    const job = exportJobQueue.enqueue(format, async () => {
      const artifact = await renderExportArtifact(
        format,
        fileRef,
        risksValidation.risks,
        notesValidation.notes
      );
      if (!artifact) {
        throw new Error(`Unsupported export format: ${format}`);
      }
      return artifact;
    });

    res.status(202).json({
      ...job,
      status_url: `/api/v1/jobs/${job.job_id}`,
      download_url: `/api/v1/jobs/${job.job_id}/download`,
    });
  });

  apiRouter.get("/jobs/:jobId", (req, res) => {
    const info = exportJobQueue.getInfo(sanitizeDownloadFilename(req.params.jobId, ""));
    if (!info) {
      res.status(404).json({ error: "Export job not found or expired." });
      return;
    }
    res.json(info);
  });

  apiRouter.get("/jobs/:jobId/download", (req, res) => {
    const artifact = exportJobQueue.getArtifact(sanitizeDownloadFilename(req.params.jobId, ""));
    if (!artifact) {
      res.status(404).json({ error: "Export job not found or expired." });
      return;
    }
    if (artifact.status === "failed") {
      res.status(500).json({ error: artifact.error ?? "Background export job failed." });
      return;
    }
    if (artifact.status !== "completed" || !artifact.buffer) {
      res.status(409).json({ error: `Export job is still ${artifact.status}.` });
      return;
    }
    res.setHeader("Content-Type", artifact.contentType ?? "application/octet-stream");
    const safeDownloadName =
      (artifact.filename ?? "export.bin").replace(/[^a-zA-Z0-9._-]/g, "").slice(0, 96) || "export.bin";
    res.setHeader("Content-Disposition", `attachment; filename="${safeDownloadName}"`);
    res.send(artifact.buffer);
  });

  apiRouter.post("/rule-packs/validate", (req, res) => {
    const validated = validateRulePack(req.body?.rulePack ?? req.body);
    if (!validated.ok) {
      res.status(400).json({ valid: false, error: validated.error });
      return;
    }
    res.json({
      valid: true,
      pack: validated.pack,
      rule_count: validated.pack.rules.length,
    });
  });

  apiRouter.post("/rule-packs/diff", (req, res) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const baseCheck = validateRulePack(b.base);
    if (!baseCheck.ok) {
      res.status(400).json({ error: `Invalid base rule pack: ${baseCheck.error}` });
      return;
    }
    const nextCheck = validateRulePack(b.next);
    if (!nextCheck.ok) {
      res.status(400).json({ error: `Invalid next rule pack: ${nextCheck.error}` });
      return;
    }
    res.json(diffRulePacks(baseCheck.pack, nextCheck.pack));
  });

  apiRouter.post("/drift/compare", (req, res) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    if (!validateTechnicalFilePayload(b.baseline) || !validateTechnicalFilePayload(b.candidate)) {
      res.status(400).json({
        error: "Provide valid baseline and candidate TechnicalFile payloads.",
      });
      return;
    }
    const baseSnap = extractSnapshotFromTechnicalFile(b.baseline as unknown as TechnicalFile);
    const candSnap = extractSnapshotFromTechnicalFile(b.candidate as unknown as TechnicalFile);
    res.json(compareBatchSnapshots(baseSnap, candSnap));
  });

  apiRouter.use((_req, res) => {
    res.status(404).json({ error: "API endpoint not found." });
  });

  app.use("/api/v1", apiRouter);
  app.use("/api", apiRouter);

  if (!isProduction) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.use((req, res) => {
      if (req.method === "GET" || req.method === "HEAD") {
        res.sendFile(path.join(distDir, "index.html"));
        return;
      }
      res.status(404).json({ error: "Not found." });
    });
  }

  return app;
}

async function startServer() {
  const app = await createApp();
  app.listen(PORT, HOST, () => {
    console.log(`TECHFILE BUILDER v${APP_VERSION} running on http://${HOST}:${PORT}`);
  });
}

const isMainEntry =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainEntry) {
  startServer().catch((err) => {
    console.error("Server failed to start:", err);
    process.exit(1);
  });
}
