/**
 * Enterprise Observability Connectors — OpenTelemetry (OTLP/JSON) & SIEM webhook ingestion.
 *
 * Security model:
 * - External webhook routes fail CLOSED when TECHFILE_WEBHOOK_SECRET is unset (HTTP 503).
 * - Accepts either Authorization: Bearer <secret> or HMAC-SHA256 X-Techfile-Signature
 *   computed over the exact raw request body, compared with crypto.timingSafeEqual.
 */

import crypto from "node:crypto";
import { TraceParser } from "./parser";
import type { IngestionReport, TraceEvent } from "./models";

export const MAX_OTLP_RECORDS = 10_000;

export interface WebhookAuthResult {
  authorized: boolean;
  configured: boolean;
  status: number;
  error?: string;
  method?: "bearer" | "hmac_sha256";
}

function timingSafeMatch(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, "utf-8");
  const b = Buffer.from(actual, "utf-8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function verifyWebhookRequestAuth(options: {
  rawBody: string;
  authorizationHeader?: string;
  signatureHeader?: string;
  configuredSecret?: string;
}): WebhookAuthResult {
  const secret = (options.configuredSecret ?? process.env.TECHFILE_WEBHOOK_SECRET ?? "").trim();
  if (!secret) {
    return {
      authorized: false,
      configured: false,
      status: 503,
      error:
        "Webhook ingestion is disabled until TECHFILE_WEBHOOK_SECRET is configured in the server environment.",
    };
  }

  const sigHeader = (options.signatureHeader ?? "").trim();
  if (sigHeader.startsWith("sha256=")) {
    const expected = `sha256=${crypto
      .createHmac("sha256", secret)
      .update(options.rawBody, "utf-8")
      .digest("hex")}`;
    if (timingSafeMatch(expected, sigHeader)) {
      return { authorized: true, configured: true, status: 200, method: "hmac_sha256" };
    }
    return {
      authorized: false,
      configured: true,
      status: 401,
      error: "Invalid webhook HMAC signature.",
    };
  }

  const authHeader = (options.authorizationHeader ?? "").trim();
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    const provided = authHeader.slice(7).trim();
    if (provided && timingSafeMatch(secret, provided)) {
      return { authorized: true, configured: true, status: 200, method: "bearer" };
    }
  }

  return {
    authorized: false,
    configured: true,
    status: 401,
    error: "Unauthorized webhook request. Provide Authorization Bearer token or X-Techfile-Signature.",
  };
}

function unixNanoToIso(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  try {
    const big = BigInt(String(raw));
    if (big <= 0n) return undefined;
    const ms = Number(big / 1_000_000n);
    if (!Number.isFinite(ms) || ms <= 0) return undefined;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
  } catch {
    return undefined;
  }
}

function extractOtlpAnyValue(val: unknown): unknown {
  if (!val || typeof val !== "object" || Array.isArray(val)) return val;
  const v = val as Record<string, unknown>;
  if (typeof v.stringValue === "string") return v.stringValue;
  if (typeof v.boolValue === "boolean") return v.boolValue;
  if (v.intValue !== undefined) {
    const n = Number(v.intValue);
    return Number.isFinite(n) ? n : String(v.intValue);
  }
  if (v.doubleValue !== undefined) {
    const n = Number(v.doubleValue);
    return Number.isFinite(n) ? n : String(v.doubleValue);
  }
  if (v.arrayValue && typeof v.arrayValue === "object") {
    const vals = (v.arrayValue as { values?: unknown[] }).values;
    if (Array.isArray(vals)) return vals.map(extractOtlpAnyValue);
  }
  return v;
}

function extractOtlpAttributes(rawAttrs: unknown): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!Array.isArray(rawAttrs)) return out;
  for (const attr of rawAttrs) {
    if (!attr || typeof attr !== "object") continue;
    const a = attr as Record<string, unknown>;
    if (typeof a.key !== "string" || !a.key) continue;
    out[a.key] = extractOtlpAnyValue(a.value);
  }
  return out;
}

function mapOtlpSeverity(sevText: unknown, sevNum: unknown): string {
  const t = typeof sevText === "string" ? sevText.toLowerCase() : "";
  if (t.includes("fatal") || t.includes("crit")) return "critical";
  if (t.includes("err")) return "error";
  if (t.includes("warn")) return "warning";
  if (t.includes("info")) return "info";
  const n = Number(sevNum);
  if (Number.isFinite(n)) {
    if (n >= 21) return "critical";
    if (n >= 17) return "error";
    if (n >= 13) return "warning";
    return "info";
  }
  return "info";
}

/**
 * Normalizes OpenTelemetry OTLP/JSON payloads (resourceLogs & resourceSpans)
 * into TECHFILE BUILDER TraceEvent records via TraceParser.
 */
export function parseOtlpJsonToEvents(
  payload: unknown,
  options: { sourceName?: string; redactIdentifiers?: boolean } = {}
): { events: TraceEvent[]; report: IngestionReport; truncated: boolean } {
  const records: Array<Record<string, unknown>> = [];
  let truncated = false;

  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("OTLP/JSON payload must be an object containing resourceLogs or resourceSpans.");
  }
  const root = payload as Record<string, unknown>;

  const pushRecord = (obj: Record<string, unknown>) => {
    if (records.length >= MAX_OTLP_RECORDS) {
      truncated = true;
      return;
    }
    records.push(obj);
  };

  if (Array.isArray(root.resourceLogs)) {
    for (const rl of root.resourceLogs) {
      if (!rl || typeof rl !== "object") continue;
      const rlObj = rl as Record<string, unknown>;
      const resAttrs = extractOtlpAttributes((rlObj.resource as Record<string, unknown> | undefined)?.attributes);
      const scopeLogs = Array.isArray(rlObj.scopeLogs) ? rlObj.scopeLogs : [];
      for (const sl of scopeLogs) {
        if (!sl || typeof sl !== "object") continue;
        const logRecords = Array.isArray((sl as Record<string, unknown>).logRecords)
          ? ((sl as Record<string, unknown>).logRecords as unknown[])
          : [];
        for (const lr of logRecords) {
          if (!lr || typeof lr !== "object") continue;
          const lrObj = lr as Record<string, unknown>;
          const attrs = { ...resAttrs, ...extractOtlpAttributes(lrObj.attributes) };
          const bodyVal = extractOtlpAnyValue(lrObj.body);
          const msg =
            typeof bodyVal === "string" ? bodyVal : bodyVal !== undefined ? JSON.stringify(bodyVal) : "OTLP log record";
          const ts = unixNanoToIso(lrObj.timeUnixNano ?? lrObj.observedTimeUnixNano);
          const severity = mapOtlpSeverity(lrObj.severityText, lrObj.severityNumber);
          pushRecord({
            ...(ts ? { timestamp: ts } : {}),
            severity,
            message: msg,
            category:
              typeof attrs["ai.event.category"] === "string"
                ? attrs["ai.event.category"]
                : severity === "error" || severity === "critical"
                ? "error"
                : "inference",
            model_version:
              attrs["gen_ai.request.model"] ?? attrs["ai.model.version"] ?? attrs["service.version"],
            user_id: attrs["enduser.id"] ?? attrs["user.id"],
            session_id: attrs["session.id"],
            decision: attrs["ai.decision"],
            human_action: attrs["ai.human_action"],
            risk_flag: attrs["ai.risk_flag"],
            latency_ms: attrs["ai.latency_ms"] ?? attrs["duration_ms"],
            confidence: attrs["ai.confidence"],
            source: options.sourceName ?? "otel-otlp",
            trace_id: lrObj.traceId,
            span_id: lrObj.spanId,
          });
        }
      }
    }
  }

  if (Array.isArray(root.resourceSpans)) {
    for (const rs of root.resourceSpans) {
      if (!rs || typeof rs !== "object") continue;
      const rsObj = rs as Record<string, unknown>;
      const resAttrs = extractOtlpAttributes((rsObj.resource as Record<string, unknown> | undefined)?.attributes);
      const scopeSpans = Array.isArray(rsObj.scopeSpans) ? rsObj.scopeSpans : [];
      for (const ss of scopeSpans) {
        if (!ss || typeof ss !== "object") continue;
        const spans = Array.isArray((ss as Record<string, unknown>).spans)
          ? ((ss as Record<string, unknown>).spans as unknown[])
          : [];
        for (const sp of spans) {
          if (!sp || typeof sp !== "object") continue;
          const spObj = sp as Record<string, unknown>;
          const attrs = { ...resAttrs, ...extractOtlpAttributes(spObj.attributes) };
          const startIso = unixNanoToIso(spObj.startTimeUnixNano);
          let durationMs: number | undefined;
          try {
            if (spObj.startTimeUnixNano && spObj.endTimeUnixNano) {
              const diff = BigInt(String(spObj.endTimeUnixNano)) - BigInt(String(spObj.startTimeUnixNano));
              if (diff >= 0n) durationMs = Math.round(Number(diff) / 1_000_000);
            }
          } catch {
            // ignore malformed nanosecond spans
          }
          const statusObj = spObj.status as Record<string, unknown> | undefined;
          const isError =
            statusObj?.code === 2 || String(statusObj?.code ?? "").toUpperCase() === "STATUS_CODE_ERROR";
          pushRecord({
            ...(startIso ? { timestamp: startIso } : {}),
            severity: isError ? "error" : "info",
            category:
              typeof attrs["ai.event.category"] === "string"
                ? attrs["ai.event.category"]
                : isError
                ? "error"
                : "inference",
            message: typeof spObj.name === "string" ? spObj.name : "OTLP span",
            model_version:
              attrs["gen_ai.request.model"] ?? attrs["ai.model.version"] ?? attrs["service.version"],
            user_id: attrs["enduser.id"] ?? attrs["user.id"],
            session_id: attrs["session.id"],
            latency_ms: durationMs ?? attrs["ai.latency_ms"],
            confidence: attrs["ai.confidence"],
            risk_flag: attrs["ai.risk_flag"],
            human_action: attrs["ai.human_action"],
            source: options.sourceName ?? "otel-otlp-spans",
            trace_id: spObj.traceId,
            span_id: spObj.spanId,
          });
        }
      }
    }
  }

  const parser = new TraceParser();
  const res = parser.ingestText(
    JSON.stringify(records),
    options.sourceName ?? "otel-otlp.json",
    {
      redactIdentifiers: options.redactIdentifiers ?? true,
      formatHint: "json",
    }
  );
  return { events: res.events, report: res.report, truncated };
}
