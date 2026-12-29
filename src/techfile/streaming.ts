/**
 * Streaming trace ingestion engine for large NDJSON / JSONL / CSV log streams.
 *
 * Reads chunks incrementally via Node Readable + readline without buffering the
 * entire raw payload in memory, while enforcing hard safety bounds on total bytes
 * and event count so oversized uploads never exhaust RAM.
 */

import readline from "node:readline";
import type { Readable } from "node:stream";
import { TraceParser } from "./parser";
import type { IngestionIssue, IngestionReport, TraceEvent } from "./models";

export const DEFAULT_MAX_STREAM_BYTES = 50 * 1024 * 1024; // 50 MB streamed limit
export const DEFAULT_MAX_STREAM_RECORDS = 50_000;

export interface StreamIngestOptions {
  format?: "jsonl" | "csv";
  sourceName?: string;
  redactIdentifiers?: boolean;
  maxBytes?: number;
  maxRecords?: number;
}

function parseCsvLine(line: string): string[] {
  const fields: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      fields.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  fields.push(cur);
  return fields;
}

export async function ingestTraceStream(
  stream: Readable,
  options: StreamIngestOptions = {}
): Promise<{ events: TraceEvent[]; report: IngestionReport; bytesRead: number; truncated: boolean }> {
  const format = options.format ?? "jsonl";
  const sourceName = options.sourceName ?? `stream.${format}`;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_STREAM_BYTES;
  const maxRecords = options.maxRecords ?? DEFAULT_MAX_STREAM_RECORDS;
  const parser = new TraceParser();

  const events: TraceEvent[] = [];
  const seenIds = new Set<string>();
  const issues: IngestionIssue[] = [];
  let bytesRead = 0;
  let lineNumber = 0;
  let malformed = 0;
  let duplicates = 0;
  let missingTs = 0;
  let invalidTs = 0;
  let truncated = false;
  let csvHeaders: string[] | null = null;

  const pushEvent = (ev: TraceEvent, lineNo: number, snippet: string) => {
    if (seenIds.has(ev.event_id)) {
      ev.duplicate_of = ev.event_id;
      duplicates += 1;
      if (issues.length < 200) {
        issues.push({
          line: lineNo,
          source: sourceName,
          severity: "warning",
          reason: `Duplicate event_id '${ev.event_id}' detected.`,
          snippet: snippet.slice(0, 140),
        });
      }
    } else {
      seenIds.add(ev.event_id);
    }
    if (ev.timestamp_status === "missing") missingTs += 1;
    if (ev.timestamp_status === "invalid") invalidTs += 1;
    events.push(ev);
  };

  stream.on("data", (chunk: Buffer | string) => {
    bytesRead += typeof chunk === "string" ? Buffer.byteLength(chunk, "utf-8") : chunk.length;
    if (bytesRead > maxBytes) {
      truncated = true;
      stream.destroy(new Error(`Stream exceeds maximum size limit (${maxBytes} bytes).`));
    }
  });

  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

  for await (const rawLine of rl) {
    lineNumber += 1;
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (events.length >= maxRecords) {
      truncated = true;
      if (issues.length < 200) {
        issues.push({
          line: lineNumber,
          source: sourceName,
          severity: "warning",
          reason: `Stream record limit (${maxRecords}) reached; remaining lines were not ingested.`,
          snippet: trimmed.slice(0, 120),
        });
      }
      rl.close();
      break;
    }

    if (format === "csv") {
      if (!csvHeaders) {
        csvHeaders = parseCsvLine(trimmed).map((h) => h.trim());
        continue;
      }
      const cols = parseCsvLine(trimmed);
      const obj: Record<string, unknown> = {};
      csvHeaders.forEach((h, idx) => {
        if (!h) return;
        const raw = (cols[idx] ?? "").trim();
        if (raw === "") return;
        if (raw === "true") obj[h] = true;
        else if (raw === "false") obj[h] = false;
        else if (/^-?\d+(\.\d+)?$/.test(raw)) obj[h] = Number(raw);
        else obj[h] = raw;
      });
      const [ev] = parser.parseObjects([obj], sourceName, {
        redactIdentifiers: options.redactIdentifiers ?? true,
      });
      if (ev) {
        pushEvent(ev, lineNumber, trimmed);
      }
    } else {
      // Streaming JSONL / NDJSON
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const [ev] = parser.parseObjects([parsed as Record<string, unknown>], sourceName, {
            redactIdentifiers: options.redactIdentifiers ?? true,
          });
          if (ev) {
            pushEvent(ev, lineNumber, trimmed);
          }
        } else {
          malformed += 1;
          if (issues.length < 200) {
            issues.push({
              line: lineNumber,
              source: sourceName,
              severity: "error",
              reason: "JSON line is not an object record.",
              snippet: trimmed.slice(0, 140),
            });
          }
        }
      } catch {
        malformed += 1;
        if (issues.length < 200) {
          issues.push({
            line: lineNumber,
            source: sourceName,
            severity: "error",
            reason: "Malformed JSON record preserved as issue.",
            snippet: trimmed.slice(0, 140),
          });
        }
      }
    }
  }

  const total = events.length + malformed;
  const penalty =
    total > 0
      ? ((malformed * 1.0 + duplicates * 0.35 + invalidTs * 0.4 + missingTs * 0.25) / total) * 100
      : 0;
  const qualityScore = total > 0 ? Math.max(0, Math.round(100 - penalty)) : 0;

  return {
    events,
    bytesRead,
    truncated,
    report: {
      detected_format: format,
      sources_processed: [sourceName],
      total_records: total,
      valid_records: events.length,
      malformed_records: malformed,
      duplicate_count: duplicates,
      missing_timestamp_count: missingTs,
      invalid_timestamp_count: invalidTs,
      schema_warnings_count: duplicates + missingTs + invalidTs,
      quality_score: qualityScore,
      quality_formula:
        "100 - ((malformed×1.0 + invalid_ts×0.4 + duplicate×0.35 + missing_ts×0.25) / total) × 100",
      issues,
    },
  };
}
