import express from "express";
import { TraceParser } from "../techfile/parser";
import { parseOtlpJsonToEvents, verifyWebhookRequestAuth } from "../techfile/connectors";
import { sanitizeString } from "../techfile/validation";
import type { RouteContext } from "./context";

export function registerEnterpriseRoutes(router: express.Router, ctx: RouteContext): void {
  router.post("/ingest-otel", (req, res) => {
    const rawBody =
      (req as express.Request & { rawBody?: string }).rawBody ?? JSON.stringify(req.body ?? {});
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
      const bundle = ctx.buildBundle(events, report, {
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

  router.post("/ingest-siem", (req, res) => {
    const rawBody =
      (req as express.Request & { rawBody?: string }).rawBody ?? JSON.stringify(req.body ?? {});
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
      const bundle = ctx.buildBundle(events, report, {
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
}
