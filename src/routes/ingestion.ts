import express from "express";
import { TraceParser } from "../techfile/parser";
import { ingestTraceStream } from "../techfile/streaming";
import {
  MAX_ZIP_BASE64_BYTES,
  sanitizeDownloadFilename,
  sanitizeString,
  validateGenerateBody,
} from "../techfile/validation";
import type { RouteContext } from "./context";

export function registerIngestionRoutes(router: express.Router, ctx: RouteContext): void {
  router.post("/generate", (req, res) => {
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
      res.json(ctx.buildBundle(events, report, d));
    } catch (err) {
      console.error("[TECHFILE GENERATE ERROR]", err);
      res.status(500).json({ error: "Failed to process traces and build technical file." });
    }
  });

  router.post("/ingest-stream", async (req, res) => {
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

      const bundle = ctx.buildBundle(events, report, {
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

  router.post("/ingest-zip", async (req, res) => {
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
        ctx.buildBundle(events, report, {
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
}
