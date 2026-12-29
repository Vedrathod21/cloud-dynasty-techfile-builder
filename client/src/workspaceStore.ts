/**
 * Local offline multi-system workspace persistence (browser localStorage).
 * Stores multiple AI system workspaces without any cloud account or backend DB,
 * reports quota errors honestly, and supports validated JSON backup/restore.
 */

import type {
  OversightDecisionRecord,
  RiskItem,
  TechnicalFile,
} from "../../src/techfile/models";
import type { DetachedSignatureEnvelope } from "../../src/techfile/signing";

export interface LocalSystemWorkspace {
  id: string;
  systemName: string;
  systemVersion: string;
  provider: string;
  intendedPurpose: string;
  tracesText: string;
  redactIdentifiers: boolean;
  thresholds: {
    maxErrorRate: number;
    maxLatencyMs: number;
    minConfidence: number;
    maxRiskFlags: number;
  };
  technicalFile: TechnicalFile | null;
  risks: RiskItem[];
  oversightNotes: Record<string, string>;
  oversightDecisions: Record<string, OversightDecisionRecord>;
  signatureEnvelope: DetachedSignatureEnvelope | null;
  updatedAt: string;
}

export interface WorkspaceSaveResult {
  ok: boolean;
  quotaExceeded?: boolean;
  error?: string;
}

export interface WorkspaceBackupFile {
  schema: "techfile_builder_workspaces_backup_v1";
  exportedAt: string;
  workspaceCount: number;
  workspaces: LocalSystemWorkspace[];
}

const WORKSPACES_KEY = "techfile_builder_workspaces_v1";
const ACTIVE_WORKSPACE_KEY = "techfile_builder_active_workspace_v1";
export const MAX_WORKSPACES = 15;
const MAX_BACKUP_IMPORT_BYTES = 12 * 1024 * 1024;

function isQuotaError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const name = "name" in err ? String((err as { name?: unknown }).name) : "";
  const code = "code" in err ? Number((err as { code?: unknown }).code) : -1;
  return name === "QuotaExceededError" || name === "NS_ERROR_DOM_QUOTA_REACHED" || code === 22 || code === 1014;
}

export function loadLocalWorkspaces(): LocalSystemWorkspace[] {
  try {
    const raw = localStorage.getItem(WORKSPACES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, MAX_WORKSPACES) : [];
  } catch {
    return [];
  }
}

export function saveLocalWorkspaces(list: LocalSystemWorkspace[]): WorkspaceSaveResult {
  try {
    localStorage.setItem(WORKSPACES_KEY, JSON.stringify(list.slice(0, MAX_WORKSPACES)));
    return { ok: true };
  } catch (err) {
    if (isQuotaError(err)) {
      return {
        ok: false,
        quotaExceeded: true,
        error:
          "Browser storage quota exceeded. Export a JSON backup and delete older local workspaces to avoid losing changes.",
      };
    }
    return {
      ok: false,
      error: "Unable to save workspaces to browser storage.",
    };
  }
}

export function loadActiveWorkspaceId(): string | null {
  try {
    const val = localStorage.getItem(ACTIVE_WORKSPACE_KEY);
    return val && val.trim() ? val : null;
  } catch {
    return null;
  }
}

export function saveActiveWorkspaceId(id: string): WorkspaceSaveResult {
  try {
    if (!id) {
      localStorage.removeItem(ACTIVE_WORKSPACE_KEY);
    } else {
      localStorage.setItem(ACTIVE_WORKSPACE_KEY, id);
    }
    return { ok: true };
  } catch (err) {
    if (isQuotaError(err)) {
      return { ok: false, quotaExceeded: true, error: "Browser storage quota exceeded." };
    }
    return { ok: false, error: "Unable to persist active workspace selection." };
  }
}

export function exportWorkspacesBackupJson(workspaces: LocalSystemWorkspace[]): string {
  const payload: WorkspaceBackupFile = {
    schema: "techfile_builder_workspaces_backup_v1",
    exportedAt: new Date().toISOString(),
    workspaceCount: workspaces.length,
    workspaces: workspaces.slice(0, MAX_WORKSPACES),
  };
  return JSON.stringify(payload, null, 2);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function numOr(v: unknown, fallback: number, min: number, max: number): number {
  if (typeof v !== "number" || !Number.isFinite(v)) return fallback;
  return Math.min(max, Math.max(min, v));
}

export function parseWorkspacesBackupJson(
  rawText: string
): { ok: true; workspaces: LocalSystemWorkspace[] } | { ok: false; error: string } {
  if (!rawText || typeof rawText !== "string") {
    return { ok: false, error: "Backup file is empty." };
  }
  if (rawText.length > MAX_BACKUP_IMPORT_BYTES) {
    return { ok: false, error: "Backup file exceeds maximum allowed size (12 MB)." };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, error: "Backup file is not valid JSON." };
  }

  let list: unknown;
  if (Array.isArray(parsed)) {
    list = parsed;
  } else if (isPlainObject(parsed) && Array.isArray(parsed.workspaces)) {
    list = parsed.workspaces;
  } else {
    return {
      ok: false,
      error: "Backup JSON must contain a workspaces array (exported by TECHFILE BUILDER).",
    };
  }

  const normalized: LocalSystemWorkspace[] = [];
  for (let i = 0; i < Math.min((list as unknown[]).length, MAX_WORKSPACES); i += 1) {
    const entry = (list as unknown[])[i];
    if (!isPlainObject(entry)) {
      return { ok: false, error: `Invalid workspace record at index ${i}.` };
    }
    const id = typeof entry.id === "string" && entry.id.trim() ? entry.id.trim().slice(0, 80) : `ws-import-${Date.now()}-${i}`;
    const systemName =
      typeof entry.systemName === "string" && entry.systemName.trim()
        ? entry.systemName.trim().slice(0, 160)
        : "Imported AI System";
    const t = isPlainObject(entry.thresholds) ? entry.thresholds : {};
    normalized.push({
      id,
      systemName,
      systemVersion:
        typeof entry.systemVersion === "string" && entry.systemVersion.trim()
          ? entry.systemVersion.trim().slice(0, 48)
          : "1.0.0",
      provider:
        typeof entry.provider === "string" && entry.provider.trim()
          ? entry.provider.trim().slice(0, 160)
          : "Cloud Dynasty Labs",
      intendedPurpose:
        typeof entry.intendedPurpose === "string" ? entry.intendedPurpose.slice(0, 1000) : "",
      tracesText: typeof entry.tracesText === "string" ? entry.tracesText : "",
      redactIdentifiers: entry.redactIdentifiers === undefined ? true : Boolean(entry.redactIdentifiers),
      thresholds: {
        maxErrorRate: numOr(t.maxErrorRate, 5, 0, 100),
        maxLatencyMs: numOr(t.maxLatencyMs, 2000, 1, 600_000),
        minConfidence: numOr(t.minConfidence, 0.75, 0, 1),
        maxRiskFlags: numOr(t.maxRiskFlags, 2, 0, 10_000),
      },
      technicalFile: isPlainObject(entry.technicalFile)
        ? (entry.technicalFile as unknown as TechnicalFile)
        : null,
      risks: Array.isArray(entry.risks) ? (entry.risks as RiskItem[]).slice(0, 500) : [],
      oversightNotes: isPlainObject(entry.oversightNotes)
        ? (entry.oversightNotes as Record<string, string>)
        : {},
      oversightDecisions: isPlainObject(entry.oversightDecisions)
        ? (entry.oversightDecisions as Record<string, OversightDecisionRecord>)
        : {},
      signatureEnvelope: isPlainObject(entry.signatureEnvelope)
        ? (entry.signatureEnvelope as unknown as DetachedSignatureEnvelope)
        : null,
      updatedAt:
        typeof entry.updatedAt === "string" && entry.updatedAt
          ? entry.updatedAt.slice(0, 64)
          : new Date().toISOString(),
    });
  }

  return { ok: true, workspaces: normalized };
}

export function formatOversightNotesForExport(
  oversightNotes: Record<string, string>,
  oversightDecisions: Record<string, OversightDecisionRecord>
): Record<string, string> {
  const merged: Record<string, string> = {};
  const allKeys = new Set([...Object.keys(oversightNotes), ...Object.keys(oversightDecisions)]);
  for (const evId of allKeys) {
    const dec = oversightDecisions[evId];
    const freeNote = oversightNotes[evId]?.trim() ?? "";
    if (dec) {
      const prefix = `[${dec.status.toUpperCase()} by ${dec.operator || "unassigned"} @ ${dec.updated_at.slice(0, 19).replace("T", " ")}Z]`;
      const body = dec.note.trim() || freeNote;
      merged[evId] = body ? `${prefix} ${body}` : prefix;
    } else if (freeNote) {
      merged[evId] = freeNote;
    }
  }
  return merged;
}
