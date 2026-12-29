import fs from "node:fs/promises";
import path from "node:path";
import express from "express";
import { getActivePublicKeyInfo } from "../techfile/signing";
import { getActiveSigningProviderStatus } from "../techfile/kms";
import { buildApiDocsHtml, buildOpenApiSpec } from "../techfile/openapi";
import { evaluateAllFrameworks } from "../techfile/frameworks/index";
import type { RouteContext } from "./context";

export function registerSystemRoutes(router: express.Router, ctx: RouteContext): void {
  router.get("/health", (_req, res) => {
    const keyInfo = getActivePublicKeyInfo();
    res.json({
      status: "ok",
      version: ctx.appVersion,
      signing_key: {
        algorithm: keyInfo.algorithm,
        key_id: keyInfo.key_id,
        key_source: keyInfo.key_source,
        fingerprint_sha256: keyInfo.fingerprint_sha256,
      },
    });
  });

  router.get("/enterprise/status", (_req, res) => {
    res.json({
      version: ctx.appVersion,
      signing_provider: getActiveSigningProviderStatus(),
      rate_limiter: {
        mode: ctx.rateLimitStore.mode,
        configured_mode: ctx.rateLimitConfiguredMode,
        ...(ctx.rateLimitWarning ? { warning: ctx.rateLimitWarning } : {}),
      },
      webhooks: {
        secret_configured: Boolean(process.env.TECHFILE_WEBHOOK_SECRET?.trim()),
        endpoints: ["/api/v1/ingest-otel", "/api/v1/ingest-siem"],
        auth_methods: ["Authorization: Bearer", "X-Techfile-Signature (HMAC-SHA256)"],
      },
      job_queue: ctx.exportJobQueue.getStats(),
      archival_exports: [
        "pdfa (ISO 19005-2 PDF/A-2b: embedded sRGB ICC OutputIntent, subsetted TrueType fonts, XMP pdfaid)",
      ],
    });
  });

  router.get("/openapi.json", (_req, res) => {
    res.json(buildOpenApiSpec());
  });

  router.get("/docs", (_req, res) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.send(buildApiDocsHtml());
  });

  router.get("/sample", async (_req, res) => {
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

  router.get("/frameworks", (_req, res) => {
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
}
