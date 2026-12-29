/**
 * Request validation, header sanitization, and lightweight rate limiting
 * for TECHFILE BUILDER API routes.
 */

import type { Request, Response, NextFunction } from "express";
import type { EvidencePacket, RiskItem, RiskSeverityLevel } from "./models";

export const MAX_TRACE_TEXT_BYTES = 8 * 1024 * 1024; // 8 MB text limit
export const MAX_ZIP_BASE64_BYTES = 10 * 1024 * 1024; // 10 MB base64 limit
export const MAX_ZIP_ENTRIES = 50;
export const MAX_ZIP_UNCOMPRESSED_BYTES = 12 * 1024 * 1024; // 12 MB zip-bomb guard
export const MAX_RISKS_COUNT = 500;
export const MAX_OVERSIGHT_NOTES = 500;
export const MAX_EVIDENCE_ITEMS = 1000;
export const MAX_EVIDENCE_PACKET_BYTES = 8 * 1024 * 1024;

export function sanitizeDownloadFilename(rawId: unknown, fallback = "technical_file"): string {
  const cleaned = String(rawId ?? "")
    .replace(/[^a-zA-Z0-9_-]/g, "")
    .slice(0, 64);
  return cleaned || fallback;
}

export function sanitizeString(value: unknown, fallback: string, maxLen = 500): string {
  if (typeof value !== "string") return fallback;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

function clampFinite(value: unknown, min: number, max: number): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value)) return undefined;
  return Math.min(max, Math.max(min, value));
}

function severityFromScore(score: number): RiskSeverityLevel {
  if (score >= 16) return "critical";
  if (score >= 10) return "high";
  if (score >= 5) return "medium";
  return "low";
}

export function validateGenerateBody(body: unknown): {
  ok: true;
  data: {
    tracesText: string;
    systemName: string;
    systemVersion: string;
    provider: string;
    intendedPurpose: string;
    redactIdentifiers: boolean;
    formatHint?: string;
    sourceName: string;
    thresholds?: {
      maxErrorRate?: number;
      maxLatencyMs?: number;
      minConfidence?: number;
      maxRiskFlags?: number;
    };
  };
} | { ok: false; error: string } {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "Request body must be a JSON object." };
  }
  const b = body as Record<string, unknown>;
  const tracesText = typeof b.tracesText === "string" ? b.tracesText : "";
  if (Buffer.byteLength(tracesText, "utf-8") > MAX_TRACE_TEXT_BYTES) {
    return { ok: false, error: "Trace payload exceeds 8 MB maximum size." };
  }

  let thresholds:
    | {
        maxErrorRate?: number;
        maxLatencyMs?: number;
        minConfidence?: number;
        maxRiskFlags?: number;
      }
    | undefined;
  if (b.thresholds && typeof b.thresholds === "object" && !Array.isArray(b.thresholds)) {
    const t = b.thresholds as Record<string, unknown>;
    thresholds = {
      maxErrorRate: clampFinite(t.maxErrorRate, 0, 100),
      maxLatencyMs: clampFinite(t.maxLatencyMs, 1, 600_000),
      minConfidence: clampFinite(t.minConfidence, 0, 1),
      maxRiskFlags: clampFinite(t.maxRiskFlags, 0, 10_000),
    };
  }

  return {
    ok: true,
    data: {
      tracesText,
      systemName: sanitizeString(b.systemName, "Demo High-Risk AI System", 160),
      systemVersion: sanitizeString(b.systemVersion, "1.0.0", 48),
      provider: sanitizeString(b.provider, "Cloud Dynasty Labs", 160),
      intendedPurpose: sanitizeString(
        b.intendedPurpose,
        "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
        1000
      ),
      redactIdentifiers: b.redactIdentifiers === undefined ? true : Boolean(b.redactIdentifiers),
      formatHint: typeof b.formatHint === "string" ? b.formatHint.toLowerCase().slice(0, 16) : undefined,
      sourceName: sanitizeString(b.sourceName, "web-input", 80),
      thresholds,
    },
  };
}

export function validateTechnicalFilePayload(payload: unknown): payload is Record<string, unknown> {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const obj = payload as Record<string, unknown>;
  return (
    typeof obj.file_id === "string" &&
    typeof obj.system_name === "string" &&
    Array.isArray(obj.sections)
  );
}

const VALID_RISK_STATUSES = new Set<RiskItem["status"]>([
  "open",
  "mitigating",
  "accepted",
  "closed",
]);
const VALID_RISK_PROVENANCE = new Set<RiskItem["provenance"]>([
  "detected",
  "inferred",
  "manual",
  "missing",
  "requires_verification",
]);

export function validateRisksPayload(
  raw: unknown
): { ok: true; risks: RiskItem[] } | { ok: false; error: string } {
  if (raw === undefined || raw === null) {
    return { ok: true, risks: [] };
  }
  if (!Array.isArray(raw)) {
    return { ok: false, error: "risks payload must be an array." };
  }
  if (raw.length > MAX_RISKS_COUNT) {
    return { ok: false, error: `risks payload exceeds maximum of ${MAX_RISKS_COUNT} items.` };
  }

  const risks: RiskItem[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      return { ok: false, error: `Invalid risk entry at index ${i}.` };
    }
    const r = item as Record<string, unknown>;
    const probability = Math.round(clampFinite(r.probability, 1, 5) ?? 3);
    const impact = Math.round(clampFinite(r.impact, 1, 5) ?? 3);
    const inherentScore = probability * impact;

    const rawResProb = clampFinite(r.residual_probability, 1, 5);
    const rawResImp = clampFinite(r.residual_impact, 1, 5);
    const residualProbability = rawResProb !== undefined ? Math.round(rawResProb) : null;
    const residualImpact = rawResImp !== undefined ? Math.round(rawResImp) : null;
    const residualScore =
      residualProbability !== null && residualImpact !== null
        ? residualProbability * residualImpact
        : null;

    const status =
      typeof r.status === "string" && VALID_RISK_STATUSES.has(r.status as RiskItem["status"])
        ? (r.status as RiskItem["status"])
        : "open";
    const provenance =
      typeof r.provenance === "string" &&
      VALID_RISK_PROVENANCE.has(r.provenance as RiskItem["provenance"])
        ? (r.provenance as RiskItem["provenance"])
        : "requires_verification";

    const sourceEventIds = Array.isArray(r.source_event_ids)
      ? r.source_event_ids
          .filter((id): id is string => typeof id === "string")
          .slice(0, 100)
          .map((id) => id.slice(0, 128))
      : [];

    const history = Array.isArray(r.history)
      ? r.history
          .filter((h): h is Record<string, unknown> => Boolean(h) && typeof h === "object")
          .slice(-50)
          .map((h) => ({
            timestamp: sanitizeString(h.timestamp, "", 64),
            note: sanitizeString(h.note, "", 400),
          }))
      : [];

    risks.push({
      risk_id: sanitizeString(r.risk_id, `RSK-${String(i + 1).padStart(3, "0")}`, 64),
      title: sanitizeString(r.title, "Untitled risk", 240),
      category: sanitizeString(r.category, "manual_review", 80),
      source_event_ids: sourceEventIds,
      provenance,
      probability,
      impact,
      inherent_score: inherentScore,
      severity: severityFromScore(inherentScore),
      mitigation: typeof r.mitigation === "string" ? r.mitigation.slice(0, 2000) : "",
      residual_probability: residualProbability,
      residual_impact: residualImpact,
      residual_score: residualScore,
      owner: sanitizeString(r.owner, "Unassigned", 120),
      review_date: sanitizeString(r.review_date, "", 32),
      status,
      rationale: typeof r.rationale === "string" ? r.rationale.slice(0, 1000) : "",
      history,
    });
  }

  return { ok: true, risks };
}

export function validateOversightNotesPayload(
  raw: unknown
): { ok: true; notes: Record<string, string> } | { ok: false; error: string } {
  if (raw === undefined || raw === null) {
    return { ok: true, notes: {} };
  }
  if (typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "oversightNotes payload must be an object." };
  }
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length > MAX_OVERSIGHT_NOTES) {
    return {
      ok: false,
      error: `oversightNotes exceeds maximum of ${MAX_OVERSIGHT_NOTES} entries.`,
    };
  }
  const notes: Record<string, string> = {};
  for (const [key, value] of entries) {
    if (typeof value !== "string") continue;
    const cleanKey = key.trim().slice(0, 128);
    if (!cleanKey) continue;
    const cleanVal = value.trim().slice(0, 2000);
    if (cleanVal) {
      notes[cleanKey] = cleanVal;
    }
  }
  return { ok: true, notes };
}

export function validateEvidencePacketPayload(
  raw: unknown
): { ok: true; packet: EvidencePacket } | { ok: false; error: string; status: 400 | 413 } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "evidencePacket must be a JSON object.", status: 400 };
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.packet_id !== "string" || !obj.packet_id.trim() || obj.packet_id.length > 128) {
    return { ok: false, error: "evidencePacket must include a valid packet_id string.", status: 400 };
  }
  if (!Array.isArray(obj.items)) {
    return { ok: false, error: "evidencePacket.items must be an array.", status: 400 };
  }
  if (obj.items.length > MAX_EVIDENCE_ITEMS) {
    return {
      ok: false,
      error: `evidencePacket.items exceeds maximum of ${MAX_EVIDENCE_ITEMS} items.`,
      status: 413,
    };
  }
  for (let i = 0; i < obj.items.length; i += 1) {
    const item = obj.items[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      return { ok: false, error: `Invalid evidence item at index ${i}.`, status: 400 };
    }
    const it = item as Record<string, unknown>;
    if (
      typeof it.item_id !== "string" ||
      typeof it.category !== "string" ||
      !Array.isArray(it.articles) ||
      !Array.isArray(it.annex_sections) ||
      !Array.isArray(it.source_events) ||
      !it.details ||
      typeof it.details !== "object" ||
      Array.isArray(it.details)
    ) {
      return {
        ok: false,
        error: `Evidence item at index ${i} is missing required fields.`,
        status: 400,
      };
    }
  }
  if (obj.hash_chain !== undefined && !Array.isArray(obj.hash_chain)) {
    return { ok: false, error: "evidencePacket.hash_chain must be an array when provided.", status: 400 };
  }
  if (Array.isArray(obj.hash_chain) && obj.hash_chain.length > MAX_EVIDENCE_ITEMS) {
    return {
      ok: false,
      error: `evidencePacket.hash_chain exceeds maximum of ${MAX_EVIDENCE_ITEMS} entries.`,
      status: 413,
    };
  }
  try {
    const byteLen = Buffer.byteLength(JSON.stringify(raw), "utf-8");
    if (byteLen > MAX_EVIDENCE_PACKET_BYTES) {
      return {
        ok: false,
        error: `evidencePacket exceeds maximum size of ${MAX_EVIDENCE_PACKET_BYTES} bytes.`,
        status: 413,
      };
    }
  } catch {
    return { ok: false, error: "evidencePacket could not be serialized.", status: 400 };
  }
  return { ok: true, packet: raw as EvidencePacket };
}

/**
 * Simple sliding-window in-memory rate limiter per client IP.
 */
export function createRateLimiter(maxRequests = 120, windowMs = 60_000) {
  const hits = new Map<string, number[]>();

  return (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const recent = (hits.get(ip) ?? []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxRequests) {
      res.status(429).json({ error: "Too many requests. Please wait a moment and try again." });
      return;
    }
    recent.push(now);
    hits.set(ip, recent);

    if (hits.size > 1000) {
      const oldestKey = hits.keys().next().value;
      if (oldestKey) hits.delete(oldestKey);
    }
    next();
  };
}
