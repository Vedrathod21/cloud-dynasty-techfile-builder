/**
 * Trace / log parser for TECHFILE BUILDER.
 * Supports JSON Lines, structured JSON arrays, and free-form text fallback.
 */

import crypto from "node:crypto";
import { EventCategory, TraceEvent } from "./models";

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

export class TraceParser {
  private defaultSource: string;
  private eventCounter = 0;

  static readonly CATEGORY_HINTS: Record<string, string[]> = {
    [EventCategory.INFERENCE]: ["inference", "predict", "generate", "llm", "model_call", "completion"],
    [EventCategory.HUMAN_OVERSIGHT]: ["oversight", "human", "reviewer", "operator", "supervisor"],
    [EventCategory.DECISION]: ["decision", "classify", "recommend", "score", "output"],
    [EventCategory.OVERRIDE]: ["override", "reject", "approve", "stop", "halt", "intervene"],
    [EventCategory.ERROR]: ["error", "exception", "fail", "crash", "timeout"],
    [EventCategory.SECURITY]: ["security", "auth", "access", "attack", "adversarial", "poison", "intrusion"],
    [EventCategory.PERFORMANCE]: ["latency", "throughput", "accuracy", "metric", "performance", "benchmark"],
    [EventCategory.DATA_ACCESS]: ["data", "dataset", "feature", "input", "query"],
    [EventCategory.MODEL_UPDATE]: ["update", "retrain", "deploy", "version", "rollback"],
    [EventCategory.SYSTEM_HEALTH]: ["health", "status", "uptime", "resource", "cpu", "memory"],
    [EventCategory.RISK_SIGNAL]: ["risk", "anomaly", "alert", "warning", "flag"],
    [EventCategory.AUDIT]: ["audit", "log", "trace", "record"],
  };

  constructor(defaultSource = "unknown") {
    this.defaultSource = defaultSource;
  }

  parseText(text: string, source = "inline"): TraceEvent[] {
    const trimmed = text.trim();
    if (!trimmed) {
      return [];
    }

    // Try JSON array
    if (trimmed.startsWith("[")) {
      try {
        const data = JSON.parse(trimmed);
        if (Array.isArray(data)) {
          return data
            .filter((item): item is Record<string, unknown> => typeof item === "object" && item !== null)
            .map((item) => this.normalize(item, source));
        }
      } catch {
        // Fallback to JSONL / raw lines
      }
    }

    // Try JSON Lines
    const events: TraceEvent[] = [];
    for (const rawLine of trimmed.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      try {
        const obj = JSON.parse(line);
        if (typeof obj === "object" && obj !== null && !Array.isArray(obj)) {
          events.push(this.normalize(obj as Record<string, unknown>, source));
        } else {
          events.push(this.fromRawMessage(line, source));
        }
      } catch {
        events.push(this.fromRawMessage(line, source));
      }
    }
    return events;
  }

  parseObjects(objects: Record<string, unknown>[], source = "objects"): TraceEvent[] {
    return objects.map((obj) => this.normalize(obj, source));
  }

  private normalize(obj: Record<string, unknown>, source: string): TraceEvent {
    this.eventCounter += 1;
    const eventId = String(obj.event_id ?? obj.id ?? `evt-${String(this.eventCounter).padStart(6, "0")}`);

    const tsRaw = obj.timestamp ?? obj.time ?? obj["@timestamp"] ?? obj.ts;
    const timestamp = this.parseTs(tsRaw);

    const msg = String(obj.message ?? obj.msg ?? obj.text ?? obj.description ?? "");
    const severity = String(obj.severity ?? obj.level ?? "info").toLowerCase();

    const category = this.inferCategory(obj, msg);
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

    const tags = Array.isArray(obj.tags) ? obj.tags.map((t) => String(t)) : [];

    return {
      event_id: eventId,
      timestamp,
      source: sourceName,
      category,
      severity,
      message: msg || JSON.stringify(obj).slice(0, 500),
      raw: obj,
      user_id: (obj.user_id ?? obj.user ?? obj.operator_id ?? null) as string | null,
      session_id: (obj.session_id ?? obj.session ?? null) as string | null,
      model_version: (obj.model_version ?? obj.model ?? obj.version ?? null) as string | null,
      input_hash: (obj.input_hash as string | undefined) ?? this.maybeHash(obj.input),
      output_hash: (obj.output_hash as string | undefined) ?? this.maybeHash(obj.output),
      decision: (obj.decision ?? obj.result ?? obj.prediction ?? null) as string | null,
      human_action: humanAction,
      risk_flag: riskFlag,
      metrics,
      tags,
    };
  }

  private fromRawMessage(line: string, source: string): TraceEvent {
    this.eventCounter += 1;
    return {
      event_id: `raw-${String(this.eventCounter).padStart(6, "0")}`,
      timestamp: new Date().toISOString(),
      source,
      category: EventCategory.OTHER,
      severity: "info",
      message: line.slice(0, 1000),
      raw: { raw_line: line },
      metrics: {},
      tags: [],
    };
  }

  private parseTs(value: unknown): string {
    if (value === undefined || value === null) {
      return new Date().toISOString();
    }
    if (typeof value === "number" && Number.isFinite(value)) {
      const ms = value > 1e12 ? value : value * 1000;
      const d = new Date(ms);
      return Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
    }
    const d = new Date(String(value));
    return Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
  }

  private inferCategory(obj: Record<string, unknown>, msg: string): EventCategory {
    const explicit = obj.category ?? obj.type ?? obj.event_type;
    if (explicit) {
      const explicitL = String(explicit).toLowerCase();
      for (const cat of Object.values(EventCategory)) {
        if (explicitL.includes(cat) || cat.includes(explicitL)) {
          return cat;
        }
      }
    }

    const text = `${msg} ${JSON.stringify(obj)}`.toLowerCase();
    let bestCat: EventCategory = EventCategory.OTHER;
    let bestScore = 0;

    for (const [cat, hints] of Object.entries(TraceParser.CATEGORY_HINTS)) {
      let score = 0;
      for (const hint of hints) {
        if (text.includes(hint)) {
          score += 1;
        }
      }
      if (score > bestScore) {
        bestScore = score;
        bestCat = cat as EventCategory;
      }
    }

    return bestScore > 0 ? bestCat : EventCategory.OTHER;
  }

  private maybeHash(value: unknown): string | null {
    if (value === undefined || value === null) {
      return null;
    }
    try {
      const s = JSON.stringify(value);
      return crypto.createHash("sha256").update(s).digest("hex").slice(0, 16);
    } catch {
      return null;
    }
  }
}
