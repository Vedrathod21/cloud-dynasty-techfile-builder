import React, { useRef, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  Download,
  ExternalLink,
  KeyRound,
  Plus,
  RotateCcw,
  Save,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import type {
  ArticleCoverageRow,
  FrameworkSummary,
  IngestionReport,
  RiskItem,
  TechnicalFile,
} from "../../../src/techfile/models";
import type {
  DetachedSignatureEnvelope,
  SignatureVerificationResult,
} from "../../../src/techfile/signing";
import type { LocalSystemWorkspace } from "../workspaceStore";

export interface SavedSnapshot {
  id: string;
  savedAt: string;
  systemName: string;
  systemVersion: string;
  eventCount: number;
  redacted: boolean;
  technicalFile: TechnicalFile;
}

interface VerificationResult {
  valid: boolean;
  strict_mode?: boolean;
  checked_items: number;
  chain_valid: boolean;
  root_hash_matches: boolean;
  computed_root_hash: string;
  stored_root_hash: string | null;
  warnings?: string[];
  authenticity_notice: string;
}

interface OverviewViewProps {
  technicalFile: TechnicalFile;
  articleCoverage: ArticleCoverageRow[];
  ingestionReport: IngestionReport;
  frameworks: FrameworkSummary[];
  risks: RiskItem[];
  snapshots: SavedSnapshot[];
  workspaces: LocalSystemWorkspace[];
  activeWorkspaceId: string | null;
  signatureEnvelope: DetachedSignatureEnvelope | null;
  onSaveWorkspace: () => void;
  onNewWorkspace: () => void;
  onSelectWorkspace: (id: string) => void;
  onDeleteWorkspace: (id: string) => void;
  onExportWorkspaces: () => void;
  onImportWorkspaces: (file: File) => void;
  onUpdateSignature: (envelope: DetachedSignatureEnvelope | null) => void;
  onSaveSnapshot: () => void;
  onRestoreSnapshot: (snap: SavedSnapshot) => void;
  onDeleteSnapshot: (id: string) => void;
  onJumpToEvidence: (filter?: string) => void;
  onJumpToFile: (sectionId?: string) => void;
  onJumpToPipeline: () => void;
  onJumpToRisk: () => void;
}

function formatProvenance(p: string): string {
  switch (p) {
    case "detected":
      return "detected";
    case "inferred":
      return "inferred";
    case "manual":
      return "manual";
    case "requires_verification":
      return "needs review";
    default:
      return "missing";
  }
}

export function OverviewView({
  technicalFile,
  articleCoverage,
  ingestionReport,
  frameworks,
  risks,
  snapshots,
  workspaces,
  activeWorkspaceId,
  signatureEnvelope,
  onSaveWorkspace,
  onNewWorkspace,
  onSelectWorkspace,
  onDeleteWorkspace,
  onExportWorkspaces,
  onImportWorkspaces,
  onUpdateSignature,
  onSaveSnapshot,
  onRestoreSnapshot,
  onDeleteSnapshot,
  onJumpToEvidence,
  onJumpToFile,
  onJumpToPipeline,
  onJumpToRisk,
}: OverviewViewProps) {
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<VerificationResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [signing, setSigning] = useState(false);
  const [sigVerifyResult, setSigVerifyResult] = useState<SignatureVerificationResult | null>(null);
  const [sigError, setSigError] = useState<string | null>(null);
  const [activeFrameworkId, setActiveFrameworkId] = useState(frameworks[0]?.framework_id ?? "iso-42001");
  const backupInputRef = useRef<HTMLInputElement | null>(null);

  const stats = (technicalFile.evidence_packet?.summary_stats ?? {}) as Record<string, unknown>;
  const totalEvents = Number(stats.total_events ?? 0);
  const oversightActions = Number(stats.oversight_actions ?? 0);
  const openRisks = risks.filter((r) => r.status !== "closed").length;

  const totalGaps = technicalFile.sections.reduce((acc, s) => acc + s.gaps.length, 0);
  const addressedGaps = technicalFile.sections.reduce(
    (acc, s) => acc + (s.addressed_gaps?.length ?? 0),
    0
  );
  const maxArticleEvents = Math.max(1, ...articleCoverage.map((a) => a.event_count));

  const selectedFramework =
    frameworks.find((f) => f.framework_id === activeFrameworkId) ?? frameworks[0];

  const handleVerifyIntegrity = async () => {
    if (!technicalFile.evidence_packet) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await fetch("/api/v1/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ evidencePacket: technicalFile.evidence_packet }),
      });
      if (!res.ok) throw new Error("Integrity verification failed");
      const data: VerificationResult = await res.json();
      setVerifyResult(data);
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : "Verification error");
    } finally {
      setVerifying(false);
    }
  };

  const handleSignManifest = async () => {
    if (!technicalFile.evidence_packet) return;
    setSigning(true);
    setSigError(null);
    setSigVerifyResult(null);
    try {
      const res = await fetch("/api/v1/sign", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ evidencePacket: technicalFile.evidence_packet }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.error || "Manifest signing failed");
      }
      const envelope: DetachedSignatureEnvelope = await res.json();
      onUpdateSignature(envelope);
    } catch (err) {
      setSigError(err instanceof Error ? err.message : "Signing error");
    } finally {
      setSigning(false);
    }
  };

  const downloadTextFile = (content: string, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleVerifySignature = async () => {
    if (!technicalFile.evidence_packet || !signatureEnvelope) return;
    setSigning(true);
    setSigError(null);
    try {
      const res = await fetch("/api/v1/verify-signature", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          evidencePacket: technicalFile.evidence_packet,
          signatureEnvelope,
        }),
      });
      if (!res.ok) throw new Error("Signature verification failed");
      const data: SignatureVerificationResult = await res.json();
      setSigVerifyResult(data);
    } catch (err) {
      setSigError(err instanceof Error ? err.message : "Signature verification error");
    } finally {
      setSigning(false);
    }
  };

  return (
    <div className="space-y-10">
      {/* Executive Intro Row */}
      <section className="flex flex-col justify-between gap-6 border-b border-cd-border pb-8 lg:flex-row lg:items-end">
        <div className="max-w-2xl">
          <div className="text-xs text-cd-gold">
            Cloud Dynasty · Beyond Boundaries. Beyond Time.
          </div>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-cd-ivory sm:text-4xl">
            {technicalFile.system_name}
          </h1>
          <p className="mt-2.5 max-w-[68ch] text-sm leading-relaxed text-cd-platinum">
            {technicalFile.intended_purpose}
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2 font-mono text-xs text-cd-platinum tabular-nums">
            <span>{technicalFile.file_id}</span>
            <span aria-hidden="true">·</span>
            <span>v{technicalFile.system_version}</span>
            <span aria-hidden="true">·</span>
            <span>format: {ingestionReport.detected_format.toUpperCase()}</span>
            <span aria-hidden="true">·</span>
            <span>
              {technicalFile.evidence_packet?.redacted ? "Identifiers redacted" : "Raw identifiers"}
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => void handleVerifyIntegrity()}
            disabled={verifying || !technicalFile.evidence_packet}
            className="inline-flex items-center gap-1.5 rounded-md border border-cd-border bg-cd-surface px-3.5 py-2 text-xs font-medium text-cd-silver whitespace-nowrap transition-colors hover:border-cd-gold hover:text-cd-ivory disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5 text-cd-gold" />
            {verifying ? "Verifying..." : "Verify Integrity"}
          </button>
          <button
            type="button"
            onClick={() => void handleSignManifest()}
            disabled={signing || !technicalFile.evidence_packet}
            className="inline-flex items-center gap-1.5 rounded-md border border-cd-border bg-cd-surface px-3.5 py-2 text-xs font-medium text-cd-silver whitespace-nowrap transition-colors hover:border-cd-gold hover:text-cd-ivory disabled:opacity-50"
          >
            <KeyRound className="h-3.5 w-3.5 text-cd-gold" />
            {signing ? "Working..." : "Sign (Ed25519)"}
          </button>
          <button
            type="button"
            onClick={onSaveSnapshot}
            className="rounded-md border border-cd-border bg-cd-elevated px-3.5 py-2 text-xs font-medium text-cd-silver whitespace-nowrap transition-colors hover:border-cd-gold hover:text-cd-ivory"
          >
            Save Snapshot
          </button>
          <button
            type="button"
            onClick={onJumpToPipeline}
            className="inline-flex items-center gap-1.5 rounded-md border border-cd-border bg-cd-surface px-3.5 py-2 text-xs font-medium text-cd-ivory whitespace-nowrap transition-colors hover:border-cd-gold"
          >
            Edit Traces
            <ArrowRight className="h-3.5 w-3.5 text-cd-gold" />
          </button>
        </div>
      </section>

      {/* Integrity & Signature Verification Result */}
      {(verifyResult || verifyError || signatureEnvelope || sigError) && (
        <section className="space-y-4 border-b border-cd-border pb-6 text-xs">
          {verifyError ? (
            <div className="text-red-700 dark:text-red-300">{verifyError}</div>
          ) : (
            verifyResult && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-3">
                  {verifyResult.valid ? (
                    <span className="inline-flex items-center gap-1.5 font-semibold text-cd-gold">
                      <CheckCircle2 className="h-4 w-4" />
                      Hash chain &amp; SHA-256 digests verified
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 font-semibold text-red-700 dark:text-red-300">
                      <AlertTriangle className="h-4 w-4" />
                      Integrity mismatch detected
                    </span>
                  )}
                  <span className="font-mono text-cd-platinum tabular-nums">
                    {verifyResult.checked_items} item(s) · chain:{" "}
                    {verifyResult.chain_valid ? "valid" : "broken"} · root:{" "}
                    {verifyResult.root_hash_matches ? "matched" : "mismatch"}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-cd-platinum break-all">
                  Manifest root SHA-256: {verifyResult.computed_root_hash}
                </div>
                {verifyResult.warnings && verifyResult.warnings.length > 0 && (
                  <ul className="space-y-0.5 text-[11px] text-red-700 dark:text-red-300">
                    {verifyResult.warnings.map((w, idx) => (
                      <li key={idx}>• {w}</li>
                    ))}
                  </ul>
                )}
                <p className="max-w-3xl text-cd-platinum">{verifyResult.authenticity_notice}</p>
              </div>
            )
          )}

          {sigError && <div className="text-red-700 dark:text-red-300">{sigError}</div>}
          {signatureEnvelope && (
            <div className="space-y-1.5 border-t border-cd-border pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-cd-silver">
                  <KeyRound className="h-3.5 w-3.5 text-cd-gold" />
                  <span>
                    {signatureEnvelope.algorithm} key: {signatureEnvelope.key_id}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    source: {signatureEnvelope.key_source}
                    {signatureEnvelope.kms_provider ? ` (${signatureEnvelope.kms_provider})` : ""}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>signed: {signatureEnvelope.signed_at.slice(0, 19).replace("T", " ")}Z</span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => void handleVerifySignature()}
                    disabled={signing}
                    className="rounded border border-cd-border bg-cd-surface px-2.5 py-1 text-[11px] font-medium text-cd-silver hover:border-cd-gold hover:text-cd-ivory"
                  >
                    Verify Signature
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      downloadTextFile(
                        JSON.stringify(signatureEnvelope, null, 2),
                        `${technicalFile.file_id}_signature.json`,
                        "application/json"
                      )
                    }
                    className="rounded border border-cd-border bg-cd-surface px-2.5 py-1 text-[11px] font-medium text-cd-silver hover:border-cd-gold hover:text-cd-ivory"
                  >
                    Download .json
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      downloadTextFile(
                        signatureEnvelope.public_key_pem,
                        `${signatureEnvelope.key_id}_public.pem`,
                        "application/x-pem-file"
                      )
                    }
                    className="rounded border border-cd-border bg-cd-surface px-2.5 py-1 text-[11px] font-medium text-cd-silver hover:border-cd-gold hover:text-cd-ivory"
                  >
                    Public Key .pem
                  </button>
                </div>
              </div>
              {sigVerifyResult && (
                <div
                  className={`text-[11px] font-semibold ${
                    sigVerifyResult.valid ? "text-cd-gold" : "text-red-700 dark:text-red-300"
                  }`}
                >
                  {sigVerifyResult.valid
                    ? "Detached Ed25519 signature verified against current manifest."
                    : `Signature check failed: ${sigVerifyResult.reason ?? "mismatch"}`}
                </div>
              )}
              <p className="max-w-3xl text-[11px] text-cd-platinum">
                {signatureEnvelope.authenticity_notice}
              </p>
            </div>
          )}
        </section>
      )}

      {/* Primary KPI Strip */}
      <section className="grid grid-cols-2 divide-y divide-cd-border border-b border-cd-border pb-8 sm:grid-cols-5 sm:divide-x sm:divide-y-0">
        <div className="pb-4 sm:pr-5 sm:pb-0">
          <div className="text-xs text-cd-platinum">Runtime events</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-cd-ivory">
            {totalEvents}
          </div>
          <div className="mt-1 text-xs text-cd-platinum">
            {ingestionReport.malformed_records} malformed · {ingestionReport.duplicate_count} dup
          </div>
        </div>
        <div className="pb-4 pl-4 sm:px-5 sm:pb-0">
          <div className="text-xs text-cd-platinum">Ingestion quality</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-cd-ivory">
            {ingestionReport.quality_score}%
          </div>
          <div className="mt-1 text-xs text-cd-platinum">
            {ingestionReport.issues.length} issue(s) logged
          </div>
        </div>
        <div className="pt-4 sm:px-5 sm:pt-0">
          <div className="text-xs text-cd-platinum">Oversight actions</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-cd-ivory">
            {oversightActions}
          </div>
          <div className="mt-1 text-xs text-cd-platinum">Article 14 records</div>
        </div>
        <button
          type="button"
          onClick={onJumpToRisk}
          className="pt-4 pl-4 text-left transition-colors hover:text-cd-gold sm:px-5 sm:pt-0"
        >
          <div className="text-xs text-cd-platinum">Open risks</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-cd-gold">
            {openRisks}
          </div>
          <div className="mt-1 text-xs text-cd-platinum">Risk register entries</div>
        </button>
        <div className="col-span-2 pt-4 sm:col-span-1 sm:pl-5 sm:pt-0">
          <div className="text-xs text-cd-platinum">Annex IV gaps</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-cd-ivory">
            {addressedGaps}/{totalGaps}
          </div>
          <div className="mt-1 text-xs text-cd-platinum">Reviewed by team</div>
        </div>
      </section>

      {/* Main Split: Article Coverage Matrix + Multi-Framework Traceability */}
      <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
        <div className="space-y-10 lg:col-span-8">
          <section>
            <div className="flex items-baseline justify-between gap-4 border-b border-cd-border pb-3">
              <div>
                <h2 className="text-lg font-semibold text-cd-ivory">
                  EU AI Act Article Coverage Matrix
                </h2>
                <p className="mt-0.5 text-xs text-cd-platinum">
                  Distinguishes detected, inferred, missing, and review-required evidence.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onJumpToEvidence()}
                className="text-xs font-medium text-cd-gold whitespace-nowrap hover:underline"
              >
                Inspect packet
              </button>
            </div>

            <div className="divide-y divide-cd-border">
              {articleCoverage.map((row) => {
                const pct = Math.round((row.event_count / maxArticleEvents) * 100);
                return (
                  <button
                    key={row.article}
                    type="button"
                    onClick={() => onJumpToEvidence(row.short_label)}
                    className="group flex w-full flex-col gap-2 py-4 text-left transition-colors hover:bg-cd-surface/70 sm:flex-row sm:items-center sm:justify-between sm:px-2"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-medium text-cd-ivory group-hover:text-cd-gold">
                        {row.article}
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-cd-platinum">
                        <span>status: {formatProvenance(row.provenance)}</span>
                        {row.needs_verification_count > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-cd-gold">
                              {row.needs_verification_count} flagged for review
                            </span>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="flex w-full items-center gap-4 sm:w-52 shrink-0">
                      <div className="h-1.5 flex-1 overflow-hidden rounded-sm bg-cd-elevated">
                        <div
                          className="h-full bg-cd-gold"
                          style={{ width: `${row.event_count > 0 ? Math.max(6, pct) : 0}%` }}
                        />
                      </div>
                      <span className="w-12 text-right font-mono text-xs tabular-nums text-cd-silver">
                        {row.event_count} evt
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Cross-Framework Traceability */}
          {frameworks.length > 0 && selectedFramework && (
            <section>
              <div className="flex flex-wrap items-end justify-between gap-4 border-b border-cd-border pb-3">
                <div>
                  <h2 className="text-lg font-semibold text-cd-ivory">
                    Cross-Framework Traceability
                  </h2>
                  <p className="mt-0.5 text-xs text-cd-platinum">
                    Separately maintained mappings for governance alignment (traceability aid, not
                    certification).
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1 rounded-md border border-cd-border bg-cd-surface p-1">
                  {frameworks.map((fw) => (
                    <button
                      key={fw.framework_id}
                      type="button"
                      onClick={() => setActiveFrameworkId(fw.framework_id)}
                      className={`rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap transition-colors ${
                        selectedFramework.framework_id === fw.framework_id
                          ? "bg-cd-gold-btn text-[#030509]"
                          : "text-cd-platinum hover:text-cd-ivory"
                      }`}
                    >
                      {fw.framework_name}
                    </button>
                  ))}
                </div>
              </div>

              <div className="mt-2 text-[11px] font-mono text-cd-platinum">
                {selectedFramework.source_ref} · {selectedFramework.version}
              </div>

              <div className="mt-2 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-cd-border text-cd-gold">
                    <tr>
                      <th className="py-2.5 pr-4 font-semibold">Control</th>
                      <th className="py-2.5 pr-4 font-semibold">Focus</th>
                      <th className="py-2.5 pr-4 font-semibold">Provenance</th>
                      <th className="py-2.5 text-right font-semibold">Events</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-cd-border">
                    {selectedFramework.controls.map((c) => (
                      <tr key={c.control_id} className="align-top">
                        <td className="py-3 pr-4 font-mono whitespace-nowrap text-cd-ivory">
                          {c.control_id}
                        </td>
                        <td className="py-3 pr-4">
                          <div className="text-cd-ivory">{c.control_title}</div>
                          <div className="mt-0.5 text-[11px] text-cd-platinum">{c.rationale}</div>
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap text-cd-platinum">
                          {formatProvenance(c.provenance)}
                        </td>
                        <td className="py-3 text-right font-mono tabular-nums text-cd-silver">
                          {c.event_count}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>

        <aside className="space-y-8 lg:col-span-4">
          {/* Annex IV Quick Readout */}
          <div>
            <div className="flex items-baseline justify-between border-b border-cd-border pb-3">
              <h2 className="text-sm font-semibold text-cd-ivory">Annex IV Sections</h2>
              <button
                type="button"
                onClick={() => onJumpToFile()}
                className="text-xs text-cd-gold hover:underline"
              >
                Open file
              </button>
            </div>
            <div className="divide-y divide-cd-border">
              {technicalFile.sections.map((sec) => {
                const openCount = sec.gaps.filter(
                  (g) => !(sec.addressed_gaps ?? []).includes(g)
                ).length;
                return (
                  <button
                    key={sec.section_id}
                    type="button"
                    onClick={() => onJumpToFile(sec.section_id)}
                    className="flex w-full items-center justify-between gap-3 py-2.5 text-left text-xs transition-colors hover:text-cd-gold"
                  >
                    <span className="truncate text-cd-silver">{sec.title}</span>
                    <span className="shrink-0 font-mono tabular-nums text-cd-platinum">
                      {Math.round(sec.completeness * 100)}%
                      {openCount > 0 ? ` · ${openCount} gap` : ""}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Packet Root Manifest */}
          {technicalFile.evidence_packet?.manifest_root_hash && (
            <div>
              <h2 className="border-b border-cd-border pb-3 text-sm font-semibold text-cd-ivory">
                Cryptographic Manifest
              </h2>
              <dl className="mt-3 space-y-2.5 text-xs">
                <div>
                  <dt className="text-cd-platinum">Packet Root SHA-256</dt>
                  <dd className="mt-0.5 break-all font-mono text-[11px] text-cd-silver">
                    {technicalFile.evidence_packet.manifest_root_hash}
                  </dd>
                </div>
                {technicalFile.manifest_hash && (
                  <div>
                    <dt className="text-cd-platinum">Technical File Manifest SHA-256</dt>
                    <dd className="mt-0.5 break-all font-mono text-[11px] text-cd-silver">
                      {technicalFile.manifest_hash}
                    </dd>
                  </div>
                )}
              </dl>
            </div>
          )}

          {/* Local Multi-System Workspaces (Offline Browser Storage) */}
          <div>
            <div className="flex items-baseline justify-between border-b border-cd-border pb-3">
              <h2 className="text-sm font-semibold text-cd-ivory">Local AI Systems</h2>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onSaveWorkspace}
                  className="inline-flex items-center gap-1 text-xs text-cd-gold hover:underline"
                >
                  <Save className="h-3 w-3" />
                  Save
                </button>
                <span aria-hidden="true" className="text-cd-platinum">·</span>
                <button
                  type="button"
                  onClick={onNewWorkspace}
                  className="inline-flex items-center gap-1 text-xs text-cd-platinum hover:text-cd-gold"
                >
                  <Plus className="h-3 w-3" />
                  New
                </button>
              </div>
            </div>
            {workspaces.length === 0 ? (
              <p className="mt-3 text-xs leading-relaxed text-cd-platinum">
                Offline browser storage. Save the current AI system to manage multiple technical
                files, risk registers, and oversight logs locally.
              </p>
            ) : (
              <div className="divide-y divide-cd-border">
                {workspaces.map((ws) => {
                  const isActive = ws.id === activeWorkspaceId;
                  return (
                    <div
                      key={ws.id}
                      className="flex items-center justify-between gap-2 py-2.5 text-xs"
                    >
                      <button
                        type="button"
                        onClick={() => onSelectWorkspace(ws.id)}
                        className="min-w-0 flex-1 text-left"
                      >
                        <div
                          className={`truncate font-medium ${
                            isActive ? "text-cd-gold" : "text-cd-ivory hover:text-cd-gold"
                          }`}
                        >
                          {ws.systemName}
                          {isActive ? " (active)" : ""}
                        </div>
                        <div className="font-mono text-[11px] tabular-nums text-cd-platinum">
                          v{ws.systemVersion} · {ws.risks.length} risk ·{" "}
                          {Object.keys(ws.oversightDecisions).length} review
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteWorkspace(ws.id)}
                        title="Delete local workspace"
                        className="rounded p-1.5 text-cd-platinum hover:bg-cd-elevated hover:text-red-700 dark:hover:text-red-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
            <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-cd-border/70 pt-3">
              <button
                type="button"
                onClick={onExportWorkspaces}
                disabled={workspaces.length === 0}
                className="inline-flex items-center gap-1 rounded border border-cd-border bg-cd-surface px-2 py-1 text-[11px] text-cd-silver hover:border-cd-gold hover:text-cd-ivory disabled:opacity-40"
              >
                <Download className="h-3 w-3 text-cd-gold" />
                Export JSON
              </button>
              <button
                type="button"
                onClick={() => backupInputRef.current?.click()}
                className="inline-flex items-center gap-1 rounded border border-cd-border bg-cd-surface px-2 py-1 text-[11px] text-cd-silver hover:border-cd-gold hover:text-cd-ivory"
              >
                <Upload className="h-3 w-3 text-cd-gold" />
                Import JSON
              </button>
              <input
                ref={backupInputRef}
                type="file"
                accept=".json,application/json"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = "";
                  if (file) onImportWorkspaces(file);
                }}
              />
            </div>
          </div>

          {/* Local Snapshot History */}
          <div>
            <h2 className="border-b border-cd-border pb-3 text-sm font-semibold text-cd-ivory">
              Saved Snapshots
            </h2>
            {snapshots.length === 0 ? (
              <p className="mt-3 text-xs leading-relaxed text-cd-platinum">
                Save a snapshot to keep a local comparison copy of generated technical files in this
                browser.
              </p>
            ) : (
              <div className="divide-y divide-cd-border">
                {snapshots.map((snap) => (
                  <div
                    key={snap.id}
                    className="flex items-center justify-between gap-2 py-2.5 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium text-cd-ivory">{snap.systemName}</div>
                      <div className="font-mono text-[11px] tabular-nums text-cd-platinum">
                        {snap.eventCount} evt · {new Date(snap.savedAt).toLocaleDateString()}
                      </div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        onClick={() => onRestoreSnapshot(snap)}
                        title="Restore snapshot"
                        className="rounded p-1.5 text-cd-platinum hover:bg-cd-elevated hover:text-cd-gold"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteSnapshot(snap.id)}
                        title="Delete snapshot"
                        className="rounded p-1.5 text-cd-platinum hover:bg-cd-elevated hover:text-red-700 dark:hover:text-red-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-2 border-t border-cd-border pt-4 text-xs">
            <a
              href="/api/v1/docs"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-cd-gold hover:underline"
            >
              API Reference (/api/v1/docs)
              <ExternalLink className="h-3 w-3" />
            </a>
            <a
              href="/api/v1/openapi.json"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-cd-platinum hover:text-cd-gold"
            >
              OpenAPI 3.1 Spec (/api/v1/openapi.json)
              <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        </aside>
      </div>
    </div>
  );
}
