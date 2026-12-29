/**
 * Extracted local multi-system workspace state & backup hook.
 * Keeps browser localStorage CRUD and QuotaExceededError handling out of App.tsx.
 */

import { useState } from "react";
import {
  exportWorkspacesBackupJson,
  loadActiveWorkspaceId,
  loadLocalWorkspaces,
  MAX_WORKSPACES,
  parseWorkspacesBackupJson,
  saveActiveWorkspaceId,
  saveLocalWorkspaces,
  type LocalSystemWorkspace,
} from "../workspaceStore";
import { triggerBlobDownload } from "./useExportActions";

interface UseLocalWorkspacesOptions {
  onNotice: (msg: string) => void;
  onError: (msg: string | null) => void;
}

export function useLocalWorkspaces({ onNotice, onError }: UseLocalWorkspacesOptions) {
  const [workspaces, setWorkspaces] = useState<LocalSystemWorkspace[]>(loadLocalWorkspaces);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string | null>(loadActiveWorkspaceId);

  const upsertWorkspace = (
    draft: Omit<LocalSystemWorkspace, "id" | "updatedAt"> & { id?: string }
  ): LocalSystemWorkspace | null => {
    const id = draft.id ?? activeWorkspaceId ?? `ws-${Date.now()}`;
    const workspace: LocalSystemWorkspace = {
      ...draft,
      id,
      systemName: draft.systemName.trim() || "Untitled AI System",
      systemVersion: draft.systemVersion.trim() || "1.0.0",
      provider: draft.provider.trim() || "Cloud Dynasty Labs",
      updatedAt: new Date().toISOString(),
    };
    const next = [workspace, ...workspaces.filter((w) => w.id !== id)];
    const saved = saveLocalWorkspaces(next);
    if (!saved.ok) {
      onError(saved.error ?? "Failed to save workspace to browser storage.");
      return null;
    }
    onError(null);
    setWorkspaces(next.slice(0, MAX_WORKSPACES));
    setActiveWorkspaceId(id);
    saveActiveWorkspaceId(id);
    onNotice(`Saved workspace "${workspace.systemName}" locally`);
    return workspace;
  };

  const clearActiveWorkspace = () => {
    setActiveWorkspaceId(null);
    saveActiveWorkspaceId("");
  };

  const selectActiveWorkspaceId = (id: string) => {
    setActiveWorkspaceId(id);
    saveActiveWorkspaceId(id);
  };

  const deleteWorkspace = (id: string) => {
    const next = workspaces.filter((w) => w.id !== id);
    const saved = saveLocalWorkspaces(next);
    if (!saved.ok) {
      onError(saved.error ?? "Failed to update local workspaces.");
      return;
    }
    setWorkspaces(next);
    if (activeWorkspaceId === id) {
      clearActiveWorkspace();
    }
    onNotice("Deleted local workspace");
  };

  const exportWorkspaces = () => {
    const json = exportWorkspacesBackupJson(workspaces);
    const blob = new Blob([json], { type: "application/json" });
    triggerBlobDownload(blob, `techfile_workspaces_backup_${new Date().toISOString().slice(0, 10)}.json`);
    onNotice(`Exported ${workspaces.length} local workspace(s)`);
  };

  const importWorkspaces = async (file: File) => {
    onError(null);
    try {
      const text = await file.text();
      const parsed = parseWorkspacesBackupJson(text);
      if (!parsed.ok) {
        onError(parsed.error);
        return;
      }
      const existingIds = new Set(parsed.workspaces.map((w) => w.id));
      const merged = [
        ...parsed.workspaces,
        ...workspaces.filter((w) => !existingIds.has(w.id)),
      ].slice(0, MAX_WORKSPACES);
      const saved = saveLocalWorkspaces(merged);
      setWorkspaces(merged);
      if (!saved.ok) {
        onError(saved.error ?? "Imported in memory, but browser storage quota was exceeded.");
        return;
      }
      onNotice(`Imported ${parsed.workspaces.length} workspace(s) from backup`);
    } catch {
      onError("Failed to read workspace backup file.");
    }
  };

  return {
    workspaces,
    activeWorkspaceId,
    upsertWorkspace,
    clearActiveWorkspace,
    selectActiveWorkspaceId,
    deleteWorkspace,
    exportWorkspaces,
    importWorkspaces,
  };
}
