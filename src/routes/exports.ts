import express from "express";
import {
  sanitizeDownloadFilename,
  validateOversightNotesPayload,
  validateRisksPayload,
  validateTechnicalFilePayload,
} from "../techfile/validation";
import type { TechnicalFile } from "../techfile/models";
import type { RouteContext } from "./context";

const SUPPORTED_EXPORT_FORMATS = new Set([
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

function resolveExportInputs(req: express.Request, ctx: RouteContext) {
  let tf: TechnicalFile | undefined;

  if (req.body?.technicalFile) {
    if (!validateTechnicalFilePayload(req.body.technicalFile)) {
      return { ok: false as const, error: "Invalid technicalFile payload structure." };
    }
    tf = req.body.technicalFile as unknown as TechnicalFile;
  } else if (typeof req.body?.fileId === "string") {
    tf = ctx.generatedFiles.get(req.body.fileId);
  }

  if (!tf) {
    return { ok: false as const, error: "Missing technicalFile payload or fileId." };
  }

  const risksValidation = validateRisksPayload(req.body?.risks);
  if (!risksValidation.ok) {
    return { ok: false as const, error: risksValidation.error };
  }

  const notesValidation = validateOversightNotesPayload(req.body?.oversightNotes);
  if (!notesValidation.ok) {
    return { ok: false as const, error: notesValidation.error };
  }

  return {
    ok: true as const,
    technicalFile: tf,
    risks: risksValidation.risks,
    oversightNotes: notesValidation.notes,
  };
}

export function registerExportRoutes(router: express.Router, ctx: RouteContext): void {
  router.post("/export/:format", async (req, res) => {
    try {
      const format = String(req.params.format || "").toLowerCase();
      if (!SUPPORTED_EXPORT_FORMATS.has(format)) {
        res
          .status(400)
          .json({ error: `Unsupported export format: ${sanitizeDownloadFilename(format)}` });
        return;
      }

      const resolved = resolveExportInputs(req, ctx);
      if (!resolved.ok) {
        res.status(400).json({ error: resolved.error });
        return;
      }

      const artifact = await ctx.renderExportArtifact(
        format,
        resolved.technicalFile,
        resolved.risks,
        resolved.oversightNotes
      );
      if (!artifact) {
        res
          .status(400)
          .json({ error: `Unsupported export format: ${sanitizeDownloadFilename(format)}` });
        return;
      }

      res.setHeader("Content-Type", artifact.contentType);
      res.setHeader("Content-Disposition", `attachment; filename="${artifact.filename}"`);
      res.send(artifact.buffer);
    } catch (err) {
      console.error("[TECHFILE EXPORT ERROR]", err);
      res.status(500).json({ error: "Failed to generate requested export report." });
    }
  });

  router.post("/jobs/export/:format", (req, res) => {
    const format = String(req.params.format || "").toLowerCase();
    if (!SUPPORTED_EXPORT_FORMATS.has(format)) {
      res
        .status(400)
        .json({ error: `Unsupported export format: ${sanitizeDownloadFilename(format)}` });
      return;
    }

    const resolved = resolveExportInputs(req, ctx);
    if (!resolved.ok) {
      res.status(400).json({ error: resolved.error });
      return;
    }

    const job = ctx.exportJobQueue.enqueue(format, async () => {
      const artifact = await ctx.renderExportArtifact(
        format,
        resolved.technicalFile,
        resolved.risks,
        resolved.oversightNotes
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

  router.get("/jobs/:jobId", (req, res) => {
    const info = ctx.exportJobQueue.getInfo(sanitizeDownloadFilename(req.params.jobId, ""));
    if (!info) {
      res.status(404).json({ error: "Export job not found or expired." });
      return;
    }
    res.json(info);
  });

  router.get("/jobs/:jobId/download", (req, res) => {
    const artifact = ctx.exportJobQueue.getArtifact(sanitizeDownloadFilename(req.params.jobId, ""));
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
      (artifact.filename ?? "export.bin").replace(/[^a-zA-Z0-9._-]/g, "").slice(0, 96) ||
      "export.bin";
    res.setHeader("Content-Disposition", `attachment; filename="${safeDownloadName}"`);
    res.send(artifact.buffer);
  });
}
