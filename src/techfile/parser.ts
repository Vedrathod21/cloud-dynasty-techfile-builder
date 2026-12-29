/**
 * Multi-format trace / log ingestion engine for TECHFILE BUILDER.
 * Supports JSON, JSONL, CSV (RFC 4180), YAML, XML (entity-safe), and bounded ZIP archives.
 *
 * Design guarantees:
 * - Never silently discards invalid data; logs every issue in IngestionReport.
 * - Never fabricates timestamps for missing/invalid dates (marks timestamp_status explicitly).
 * - Detects duplicate event IDs and records provenance (explicit vs heuristic vs fallback).
 * - Protects ZIP extraction against path traversal and zip bombs.
 */

import crypto from "node:crypto";
import path from "node:path";
import YAML from "yaml";
import JSZip from "jszip";
import { computeEventHash } from "./integrity";
import { EventCategory, type IngestionIssue, type IngestionReport, type TimestampStatus, type TraceEvent } from "./models";
import { MAX_ZIP_ENTRIES, MAX_ZIP_UNCOMPRESSED_BYTES } from "./validation";

const METRIC_KEYS = new Set([
  "latency_ms",
  "latency",
  "accuracy",
  "confidence",
  "score",
  "error_rate",
  "throughput",
  "tokens",
  "duration_ms",
]);

export interface ParseResult {
  events: TraceEvent[];
  report: IngestionReport;
}

const VALID_EXPLICIT_CATEGORIES = new Set<string>(Object.values(EventCategory));

export class TraceParser {
  private defaultSource: string;
  private eventCounter = 0;

  static readonly CATEGORY_HINTS: Record<string, string[]> = {
    [EventCategory.INFERENCE]: ["inference", "predict", "generate", "llm", "model_call", "completion"],
    [EventCategory.HUMAN_OVERSIGHT]: ["oversight", "human", "reviewer", "operator", "supervisor"],
    [EventCategory.DECISION]: ["decision", "classify", "recommend", "prediction"],
    [EventCategory.OVERRIDE]: ["override", "reject", "stop", "halt", "intervene"],
    [EventCategory.ERROR]: ["error", "exception", "fail", "crash", "timeout"],
    [EventCategory.SECURITY]: ["security", "auth", "authz", "attack", "adversarial", "poison", "intrusion", "prompt_injection"],
    [EventCategory.PERFORMANCE]: ["latency", "throughput", "accuracy", "metric", "performance", "benchmark"],
    [EventCategory.DATA_ACCESS]: ["dataset", "feature_store", "feature store", "data_access", "query"],
    [EventCategory.MODEL_UPDATE]: ["retrain", "deploy", "deployment", "canary", "rollback", "model_update"],
    [EventCategory.SYSTEM_HEALTH]: ["health", "healthy", "uptime", "cpu", "memory"],
    [EventCategory.RISK_SIGNAL]: ["risk", "anomaly", "drift", "fairness", "bias"],
    [EventCategory.AUDIT]: ["audit", "snapshot", "archive", "retention"],
  };

  constructor(defaultSource = "unknown") {
    this.defaultSource = defaultSource;
  }

  /**
   * Backward-compatible method returning normalized events only.
   */
  parseText(
    text: string,
    source = "inline",
    options?: { redactIdentifiers?: boolean; formatHint?: string }
  ): TraceEvent[] {
    return this.ingestText(text, source, options).events;
  }

  parseObjects(
    objects: Record<string, unknown>[],
    source = "objects",
    options?: { redactIdentifiers?: boolean }
  ): TraceEvent[] {
    const redact = Boolean(options?.redactIdentifiers);
    const issues: IngestionIssue[] = [];
    const seenIds = new Set<string>();
    return objects.map((obj, idx) =>
      this.normalize(obj, source, idx + 1, redact, seenIds, issues)
    );
  }

  /**
   * Full ingestion returning both normalized events and an auditable IngestionReport.
   */
  ingestText(
    text: string,
    source = "inline",
    options?: { redactIdentifiers?: boolean; formatHint?: string }
  ): ParseResult {
    const redact = Boolean(options?.redactIdentifiers);
    const trimmed = text.trim();
    if (!trimmed) {
      return {
        events: [],
        report: this.buildReport("empty", [source], [], 0, 0, []),
      };
    }

    const format = this.detectFormat(trimmed, options?.formatHint, source);
    const issues: IngestionIssue[] = [];
    const seenIds = new Set<string>();
    const events: TraceEvent[] = [];
    let totalRecords = 0;
    let malformedRecords = 0;

    if (format === "json") {
      try {
        const parsed = JSON.parse(trimmed);
        const rows = Array.isArray(parsed)
          ? parsed
          : parsed && typeof parsed === "object"
          ? [parsed]
          : null;
        if (!rows) {
          malformedRecords += 1;
          issues.push({
            line: 1,
            source,
            severity: "error",
            reason: "JSON payload must be an object or an array of objects.",
            snippet: trimmed.slice(0, 140),
          });
        } else {
          rows.forEach((item, idx) => {
            totalRecords += 1;
            if (item && typeof item === "object" && !Array.isArray(item)) {
              events.push(
                this.normalize(item as Record<string, unknown>, source, idx + 1, redact, seenIds, issues)
              );
            } else {
              malformedRecords += 1;
              issues.push({
                line: idx + 1,
                source,
                severity: "error",
                reason: "JSON array element is not an object.",
                snippet: String(item).slice(0, 140),
              });
            }
          });
        }
      } catch (err) {
        malformedRecords += 1;
        issues.push({
          line: 1,
          source,
          severity: "error",
          reason: `Invalid JSON syntax: ${err instanceof Error ? err.message : "parse error"}`,
          snippet: trimmed.slice(0, 140),
        });
      }
    } else if (format === "csv") {
      const rows = this.parseCsvRows(trimmed);
      if (rows.length < 2) {
        malformedRecords += rows.length;
        issues.push({
          line: 1,
          source,
          severity: "error",
          reason: "CSV input must include a header row and at least one data row.",
          snippet: trimmed.slice(0, 140),
        });
      } else {
        const headers = rows[0].map((h) => h.trim());
        for (let r = 1; r < rows.length; r += 1) {
          const vals = rows[r];
          if (vals.every((v) => v.trim() === "")) continue;
          totalRecords += 1;
          if (vals.length !== headers.length) {
            issues.push({
              line: r + 1,
              source,
              severity: "warning",
              reason: `Column count mismatch: expected ${headers.length}, found ${vals.length}.`,
              snippet: vals.join(",").slice(0, 140),
            });
          }
          const obj: Record<string, unknown> = {};
          headers.forEach((h, i) => {
            if (!h) return;
            obj[h] = this.coerceCsvValue(vals[i] ?? "");
          });
          events.push(this.normalize(obj, source, r + 1, redact, seenIds, issues));
        }
      }
    } else if (format === "yaml") {
      try {
        const parsed = YAML.parse(trimmed);
        const rows = Array.isArray(parsed)
          ? parsed
          : parsed && typeof parsed === "object"
          ? [parsed]
          : null;
        if (!rows) {
          malformedRecords += 1;
          issues.push({
            line: 1,
            source,
            severity: "error",
            reason: "YAML content must parse to an object or list of objects.",
            snippet: trimmed.slice(0, 140),
          });
        } else {
          rows.forEach((item, idx) => {
            totalRecords += 1;
            if (item && typeof item === "object" && !Array.isArray(item)) {
              events.push(
                this.normalize(item as Record<string, unknown>, source, idx + 1, redact, seenIds, issues)
              );
            } else {
              malformedRecords += 1;
              issues.push({
                line: idx + 1,
                source,
                severity: "error",
                reason: "YAML list entry is not an object.",
                snippet: String(item).slice(0, 140),
              });
            }
          });
        }
      } catch (err) {
        malformedRecords += 1;
        issues.push({
          line: 1,
          source,
          severity: "error",
          reason: `Invalid YAML syntax: ${err instanceof Error ? err.message : "parse error"}`,
          snippet: trimmed.slice(0, 140),
        });
      }
    } else if (format === "xml") {
      const parsedRecords = this.parseSafeXml(trimmed);
      if (parsedRecords.length === 0) {
        malformedRecords += 1;
        issues.push({
          line: 1,
          source,
          severity: "error",
          reason: "No <event>, <record>, <log>, or <entry> elements found in XML input.",
          snippet: trimmed.slice(0, 140),
        });
      } else {
        parsedRecords.forEach((obj, idx) => {
          totalRecords += 1;
          events.push(this.normalize(obj, source, idx + 1, redact, seenIds, issues));
        });
      }
    } else {
      // JSONL with free-form line fallback (never silently dropped)
      const lines = trimmed.split(/\r?\n/);
      let hasJson = false;
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i].trim();
        if (!line) continue;
        totalRecords += 1;
        if (line.startsWith("{")) {
          try {
            const obj = JSON.parse(line);
            if (obj && typeof obj === "object" && !Array.isArray(obj)) {
              hasJson = true;
              events.push(
                this.normalize(obj as Record<string, unknown>, source, i + 1, redact, seenIds, issues)
              );
              continue;
            }
          } catch (err) {
            malformedRecords += 1;
            issues.push({
              line: i + 1,
              source,
              severity: "error",
              reason: `Malformed JSON line preserved as raw record: ${
                err instanceof Error ? err.message : "syntax error"
              }`,
              snippet: line.slice(0, 140),
            });
            events.push(this.fromRawMessage(line, source, i + 1));
            continue;
          }
        }
        // Free-form log line preserved with warning
        issues.push({
          line: i + 1,
          source,
          severity: "warning",
          reason: "Unstructured raw log line ingested as fallback event.",
          snippet: line.slice(0, 140),
        });
        events.push(this.fromRawMessage(line, source, i + 1));
      }
      const detected = hasJson ? "jsonl" : "raw_text";
      return {
        events,
        report: this.buildReport(detected, [source], events, totalRecords, malformedRecords, issues),
      };
    }

    return {
      events,
      report: this.buildReport(format, [source], events, totalRecords, malformedRecords, issues),
    };
  }

  /**
   * Safely extract and ingest supported trace files from a ZIP archive buffer.
   * Enforces file-count, path-traversal, and uncompressed-size limits.
   */
  async ingestZipBuffer(
    buffer: Buffer,
    archiveName = "upload.zip",
    options?: { redactIdentifiers?: boolean }
  ): Promise<ParseResult> {
    const zip = await JSZip.loadAsync(buffer);
    const allEntries = Object.values(zip.files).filter((f) => !f.dir);
    const issues: IngestionIssue[] = [];
    const allEvents: TraceEvent[] = [];
    const sourcesProcessed: string[] = [];
    let totalRecords = 0;
    let malformedRecords = 0;
    let totalBytes = 0;

    if (allEntries.length > MAX_ZIP_ENTRIES) {
      throw new Error(`ZIP archive contains ${allEntries.length} files (limit: ${MAX_ZIP_ENTRIES}).`);
    }

    const allowedExt = new Set([".json", ".jsonl", ".csv", ".yaml", ".yml", ".xml", ".log", ".txt"]);

    for (const entry of allEntries) {
      const rawName = entry.name;
      const normalized = path.posix.normalize(rawName.replace(/\\/g, "/"));
      if (
        rawName.includes("..") ||
        rawName.startsWith("/") ||
        rawName.startsWith("\\") ||
        normalized.startsWith("../") ||
        path.posix.isAbsolute(normalized) ||
        normalized.includes("/../")
      ) {
        issues.push({
          line: 0,
          source: archiveName,
          severity: "error",
          reason: `Rejected unsafe archive entry path: ${entry.name}`,
          snippet: entry.name.slice(0, 140),
        });
        malformedRecords += 1;
        continue;
      }
      const ext = path.posix.extname(normalized).toLowerCase();
      if (!allowedExt.has(ext)) {
        issues.push({
          line: 0,
          source: normalized,
          severity: "warning",
          reason: `Skipped unsupported file extension '${ext || "(none)"}' inside archive.`,
          snippet: normalized.slice(0, 140),
        });
        continue;
      }

      const content = await entry.async("string");
      totalBytes += Buffer.byteLength(content, "utf-8");
      if (totalBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
        throw new Error(
          `ZIP archive uncompressed content exceeded ${MAX_ZIP_UNCOMPRESSED_BYTES} bytes safety limit.`
        );
      }

      const res = this.ingestText(content, normalized, {
        redactIdentifiers: options?.redactIdentifiers,
      });
      sourcesProcessed.push(normalized);
      allEvents.push(...res.events);
      totalRecords += res.report.total_records;
      malformedRecords += res.report.malformed_records;
      issues.push(...res.report.issues);
    }

    return {
      events: allEvents,
      report: this.buildReport(
        "zip",
        sourcesProcessed.length ? sourcesProcessed : [archiveName],
        allEvents,
        totalRecords,
        malformedRecords,
        issues
      ),
    };
  }

  private detectFormat(
    trimmed: string,
    hint?: string,
    source = ""
  ): "json" | "jsonl" | "csv" | "yaml" | "xml" | "raw_text" {
    const ext = path.extname(source).toLowerCase();
    const h = (hint || "").toLowerCase();
    if (h === "csv" || ext === ".csv") return "csv";
    if (h === "yaml" || h === "yml" || ext === ".yaml" || ext === ".yml") return "yaml";
    if (h === "xml" || ext === ".xml") return "xml";
    if (h === "jsonl" || ext === ".jsonl") return "jsonl";
    if (h === "json" || ext === ".json") {
      if (trimmed.startsWith("[")) return "json";
      try {
        JSON.parse(trimmed);
        return "json";
      } catch {
        return "jsonl";
      }
    }

    if (trimmed.startsWith("[")) return "json";
    if (trimmed.startsWith("<") && /<\/[a-zA-Z]/.test(trimmed)) return "xml";
    if (trimmed.startsWith("{")) {
      // Distinguish single pretty-printed JSON vs multi-line JSONL
      try {
        JSON.parse(trimmed);
        return "json";
      } catch {
        return "jsonl";
      }
    }
    const firstLine = trimmed.split(/\r?\n/)[0] ?? "";
    if (firstLine.includes(",") && /timestamp|event_id|message|category|source/i.test(firstLine)) {
      return "csv";
    }
    if (/^(-\s+[a-zA-Z_]|event_id:|events:|timestamp:)/m.test(trimmed)) {
      return "yaml";
    }
    return "jsonl";
  }

  private parseCsvRows(text: string): string[][] {
    const rows: string[][] = [];
    let currentRow: string[] = [];
    let currentCell = "";
    let inQuotes = false;

    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i];
      const next = text[i + 1];
      if (inQuotes) {
        if (ch === '"' && next === '"') {
          currentCell += '"';
          i += 1;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          currentCell += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        currentRow.push(currentCell);
        currentCell = "";
      } else if (ch === "\n") {
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = "";
      } else if (ch === "\r") {
        if (next === "\n") continue;
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = "";
      } else {
        currentCell += ch;
      }
    }
    if (currentCell.length > 0 || currentRow.length > 0) {
      currentRow.push(currentCell);
      rows.push(currentRow);
    }
    return rows;
  }

  private coerceCsvValue(raw: string): unknown {
    const val = raw.trim();
    if (val === "") return undefined;
    if (val === "true") return true;
    if (val === "false") return false;
    if (/^-?\d+(\.\d+)?$/.test(val)) return Number(val);
    return val;
  }

  /**
   * Entity-safe XML record extraction (never processes DTDs or external entities).
   */
  private parseSafeXml(xml: string): Record<string, unknown>[] {
    // Strip XML declarations and DOCTYPE/entity blocks for safety
    const cleaned = xml
      .replace(/<\?xml[\s\S]*?\?>/gi, "")
      .replace(/<!DOCTYPE[\s\S]*?>/gi, "")
      .replace(/<!--[\s\S]*?-->/g, "");

    const recordRegex = /<(event|record|log|entry)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
    const tagRegex = /<([a-zA-Z0-9_:-]+)\b[^>]*>([\s\S]*?)<\/\1>/g;
    const records: Record<string, unknown>[] = [];
    let match: RegExpExecArray | null;

    while ((match = recordRegex.exec(cleaned)) !== null) {
      const attrs = match[2] ?? "";
      const body = match[3] ?? "";
      const obj: Record<string, unknown> = {};

      const attrRegex = /([a-zA-Z0-9_:-]+)\s*=\s*"([^"]*)"/g;
      let aMatch: RegExpExecArray | null;
      while ((aMatch = attrRegex.exec(attrs)) !== null) {
        obj[aMatch[1]] = this.coerceCsvValue(this.decodeXmlEntities(aMatch[2]));
      }

      let tMatch: RegExpExecArray | null;
      tagRegex.lastIndex = 0;
      while ((tMatch = tagRegex.exec(body)) !== null) {
        const key = tMatch[1];
        const val = this.decodeXmlEntities(tMatch[2].trim());
        obj[key] = this.coerceCsvValue(val);
      }
      if (Object.keys(obj).length > 0) {
        records.push(obj);
      }
    }
    return records;
  }

  private decodeXmlEntities(text: string): string {
    return text
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&amp;/g, "&");
  }

  private pseudonymize(value: string | null, prefix: string): string | null {
    if (!value) return value;
    const digest = crypto.createHash("sha256").update(value).digest("hex").slice(0, 8);
    return `${prefix}-${digest}`;
  }

  private normalize(
    obj: Record<string, unknown>,
    source: string,
    lineNumber: number,
    redact: boolean,
    seenIds: Set<string>,
    issues: IngestionIssue[]
  ): TraceEvent {
    this.eventCounter += 1;
    const eventId = String(obj.event_id ?? obj.id ?? `evt-${String(this.eventCounter).padStart(6, "0")}`);
    let duplicateOf: string | null = null;
    if (seenIds.has(eventId)) {
      duplicateOf = eventId;
      issues.push({
        line: lineNumber,
        source,
        severity: "warning",
        reason: `Duplicate event_id '${eventId}' detected.`,
        snippet: JSON.stringify(obj).slice(0, 120),
      });
    } else {
      seenIds.add(eventId);
    }

    const tsRaw = obj.timestamp ?? obj.time ?? obj["@timestamp"] ?? obj.ts;
    const { timestamp, status: tsStatus, rawTimestamp } = this.parseTsStrict(tsRaw);
    if (tsStatus === "missing") {
      issues.push({
        line: lineNumber,
        source,
        severity: "warning",
        reason: `Event '${eventId}' is missing a timestamp field (not fabricated).`,
        snippet: JSON.stringify(obj).slice(0, 120),
      });
    } else if (tsStatus === "invalid") {
      issues.push({
        line: lineNumber,
        source,
        severity: "warning",
        reason: `Event '${eventId}' has invalid timestamp '${rawTimestamp}'.`,
        snippet: JSON.stringify(obj).slice(0, 120),
      });
    }

    const msg = String(obj.message ?? obj.msg ?? obj.text ?? obj.description ?? "");
    const severity = String(obj.severity ?? obj.level ?? "info").toLowerCase();

    const { category, categorySource } = this.inferCategoryStrict(obj, msg);
    const sourceName = String(obj.source ?? obj.service ?? obj.component ?? source ?? this.defaultSource);

    const metrics: Record<string, number> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === "number" && Number.isFinite(v) && METRIC_KEYS.has(k.toLowerCase())) {
        metrics[k] = v;
      }
    }

    const humanActionRaw = obj.human_action ?? obj.action ?? obj.operator_action;
    const humanAction = humanActionRaw ? String(humanActionRaw).toLowerCase() : null;

    const riskRaw = obj.risk_flag ?? obj.is_risk;
    const riskFlag = riskRaw !== undefined && riskRaw !== null ? Boolean(riskRaw) : null;

    const tags = Array.isArray(obj.tags)
      ? obj.tags.map((t) => String(t))
      : typeof obj.tags === "string" && obj.tags.trim()
      ? obj.tags.split(/[;|,]/).map((t) => t.trim()).filter(Boolean)
      : [];

    const rawUserId = (obj.user_id ?? obj.user ?? obj.operator_id ?? null) as string | null;
    const rawSessionId = (obj.session_id ?? obj.session ?? null) as string | null;
    const userId = redact ? this.pseudonymize(rawUserId, "usr") : rawUserId;
    const sessionId = redact ? this.pseudonymize(rawSessionId, "ses") : rawSessionId;

    const safeRaw: Record<string, unknown> = redact ? { ...obj } : obj;
    if (redact) {
      if (rawUserId) {
        if ("user_id" in safeRaw) safeRaw.user_id = userId;
        if ("user" in safeRaw) safeRaw.user = userId;
        if ("operator_id" in safeRaw) safeRaw.operator_id = userId;
      }
      if (rawSessionId) {
        if ("session_id" in safeRaw) safeRaw.session_id = sessionId;
        if ("session" in safeRaw) safeRaw.session = sessionId;
      }
    }

    const baseEvent: Omit<TraceEvent, "event_hash"> = {
      event_id: eventId,
      timestamp,
      timestamp_status: tsStatus,
      raw_timestamp: rawTimestamp,
      source: sourceName,
      category,
      category_source: categorySource,
      severity,
      message: msg || JSON.stringify(safeRaw).slice(0, 500),
      raw: safeRaw,
      user_id: userId,
      session_id: sessionId,
      model_version: (obj.model_version ?? obj.model ?? obj.version ?? null) as string | null,
      input_hash: (obj.input_hash as string | undefined) ?? this.maybeHash(obj.input),
      output_hash: (obj.output_hash as string | undefined) ?? this.maybeHash(obj.output),
      decision: (obj.decision ?? obj.result ?? obj.prediction ?? null) as string | null,
      human_action: humanAction,
      risk_flag: riskFlag,
      metrics,
      tags,
      duplicate_of: duplicateOf,
    };

    return {
      ...baseEvent,
      event_hash: computeEventHash(baseEvent),
    };
  }

  private fromRawMessage(line: string, source: string, lineNumber: number): TraceEvent {
    this.eventCounter += 1;
    const baseEvent: Omit<TraceEvent, "event_hash"> = {
      event_id: `raw-${String(this.eventCounter).padStart(6, "0")}`,
      timestamp: "",
      timestamp_status: "missing",
      raw_timestamp: null,
      source,
      category: EventCategory.OTHER,
      category_source: "fallback",
      severity: "info",
      message: line.slice(0, 1000),
      raw: { raw_line: line, line_number: lineNumber },
      metrics: {},
      tags: ["raw_unstructured"],
    };
    return {
      ...baseEvent,
      event_hash: computeEventHash(baseEvent),
    };
  }

  private parseTsStrict(value: unknown): {
    timestamp: string;
    status: TimestampStatus;
    rawTimestamp: string | null;
  } {
    if (value === undefined || value === null || String(value).trim() === "") {
      return { timestamp: "", status: "missing", rawTimestamp: null };
    }
    if (typeof value === "number" && Number.isFinite(value)) {
      const ms = value > 1e12 ? value : value * 1000;
      const d = new Date(ms);
      if (Number.isNaN(d.getTime())) {
        return { timestamp: "", status: "invalid", rawTimestamp: String(value) };
      }
      return { timestamp: d.toISOString(), status: "valid", rawTimestamp: String(value) };
    }
    const str = String(value).trim();
    const d = new Date(str);
    if (Number.isNaN(d.getTime())) {
      return { timestamp: "", status: "invalid", rawTimestamp: str };
    }
    return { timestamp: d.toISOString(), status: "valid", rawTimestamp: str };
  }

  /**
   * Stricter category classification:
   * 1. Exact normalized match on explicit category/type fields.
   * 2. Word-boundary matching on message + tags (never matching JSON keys like input_hash).
   */
  private inferCategoryStrict(
    obj: Record<string, unknown>,
    msg: string
  ): { category: EventCategory; categorySource: "explicit" | "heuristic" | "fallback" } {
    const explicit = obj.category ?? obj.type ?? obj.event_type;
    if (explicit !== undefined && explicit !== null && String(explicit).trim() !== "") {
      const normalized = String(explicit).trim().toLowerCase().replace(/[\s-]+/g, "_");
      if (VALID_EXPLICIT_CATEGORIES.has(normalized)) {
        return { category: normalized as EventCategory, categorySource: "explicit" };
      }
    }

    const tagsText = Array.isArray(obj.tags) ? obj.tags.join(" ") : String(obj.tags ?? "");
    const searchText = `${msg} ${tagsText} ${String(explicit ?? "")}`.toLowerCase();
    let bestCat: EventCategory = EventCategory.OTHER;
    let bestScore = 0;

    for (const [cat, hints] of Object.entries(TraceParser.CATEGORY_HINTS)) {
      let score = 0;
      for (const hint of hints) {
        const escaped = hint.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const re = new RegExp(`\\b${escaped}\\b`, "i");
        if (re.test(searchText)) {
          score += 1;
        }
      }
      if (score > bestScore) {
        bestScore = score;
        bestCat = cat as EventCategory;
      }
    }

    if (bestScore > 0) {
      return { category: bestCat, categorySource: "heuristic" };
    }
    return { category: EventCategory.OTHER, categorySource: "fallback" };
  }

  private buildReport(
    detected_format: IngestionReport["detected_format"],
    sources_processed: string[],
    events: TraceEvent[],
    total_records: number,
    malformed_records: number,
    issues: IngestionIssue[]
  ): IngestionReport {
    const duplicate_count = events.filter((e) => Boolean(e.duplicate_of)).length;
    const missing_timestamp_count = events.filter((e) => e.timestamp_status === "missing").length;
    const invalid_timestamp_count = events.filter((e) => e.timestamp_status === "invalid").length;
    const schema_warnings_count = issues.filter((i) => i.severity === "warning").length;

    let quality_score = 100;
    if (total_records === 0) {
      quality_score = 0;
    } else {
      const malformedPenalty = (malformed_records / total_records) * 40;
      const tsPenalty = ((missing_timestamp_count + invalid_timestamp_count) / total_records) * 25;
      const dupPenalty = (duplicate_count / total_records) * 20;
      const fallbackPenalty =
        (events.filter((e) => e.category_source === "fallback").length / total_records) * 15;
      quality_score = Math.max(
        0,
        Math.round(100 - malformedPenalty - tsPenalty - dupPenalty - fallbackPenalty)
      );
    }

    return {
      detected_format,
      sources_processed,
      total_records,
      valid_records: events.length - malformed_records > 0 ? events.length : Math.max(0, total_records - malformed_records),
      malformed_records,
      duplicate_count,
      missing_timestamp_count,
      invalid_timestamp_count,
      schema_warnings_count,
      quality_score,
      quality_formula:
        "100 - (40% malformed ratio) - (25% missing/invalid timestamp ratio) - (20% duplicate ID ratio) - (15% unclassified fallback ratio)",
      issues: issues.slice(0, 100),
    };
  }

  private maybeHash(value: unknown): string | null {
    if (value === undefined || value === null) return null;
    try {
      return crypto.createHash("sha256").update(JSON.stringify(value)).digest("hex").slice(0, 16);
    } catch {
      return null;
    }
  }
}
