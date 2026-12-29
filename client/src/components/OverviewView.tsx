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
import { CloudDynastyEmblem } from "./CloudDynastyEmblem";
import celestialHorizonImg from "../../../src/assets/images/cd_celestial_horizon_1798545963246.jpg";
import lightRealmHorizonImg from "../../../src/assets/images/cd_light_realm_horizon_1798545965311.jpg";

const SEVEN_PILLARS: Array<{ num: string; title: string; subtitle: string; target?: "pipeline" | "evidence" | "risk" | "file" }> = [
  { num: "01", title: "The Entrance", subtitle: "Sovereign identity & founding context" },
  { num: "02", title: "The Identity", subtitle: "Annex IV system purpose & DNA", target: "file" },
  { num: "03", title: "The Empire", subtitle: "Multi-system local workspaces" },
  { num: "04", title: "The Creation", subtitle: "Trace ingestion & rule mapping", target: "pipeline" },
  { num: "05", title: "The Vision", subtitle: "Clarity beyond regulatory horizons", target: "file" },
  { num: "06", title: "The Legacy", subtitle: "Cryptographic manifests & proofs", target: "evidence" },
  { num: "07", title: "The Connection", subtitle: "OpenAPI specs & audit exports", target: "risk" },
];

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
    <div className="cd-reveal space-y-12">
      {/* 01 · The Entrance — Sovereign Celestial Horizon Banner */}
      <section className="relative overflow-hidden rounded-[16px] border border-cd-border/80 bg-[#030509] text-[#F4F3EF]">
        <img
          src={celestialHorizonImg}
          alt="Cloud Dynasty celestial twilight horizon"
          referrerPolicy="no-referrer"
          className="pointer-events-none absolute inset-0 h-full w-full object-cover object-bottom opacity-80"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#030509]/92 via-[#080F1D]/72 to-[#030509]/55"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-0 bottom-0 h-px bg-gradient-to-r from-transparent via-[#C8A96B]/60 to-transparent"
        />

        <div className="relative z-10 flex flex-col justify-between gap-8 px-7 py-10 sm:px-10 sm:py-12 lg:flex-row lg:items-end">
          <div className="max-w-2xl">
            <div className="flex items-center gap-2.5 font-mono text-[11px] tracking-[0.18em] text-[#C8A96B] uppercase">
              <CloudDynastyEmblem size={18} animated={false} className="text-[#D9E0E8]" />
              <span>01 · The Entrance</span>
              <span aria-hidden="true" className="text-[#AAB7C8]/50">·</span>
              <span className="text-[#D9E0E8]/90">Beyond Boundaries, Beyond Time</span>
            </div>

            <h1 className="mt-4 font-heading text-4xl font-semibold tracking-tight text-[#F4F3EF] sm:text-5xl">
              {technicalFile.system_name}
            </h1>
            <p className="mt-1.5 font-display text-xl italic text-[#D9E0E8]/90">
              We were made to redefine infinity.
            </p>
            <p className="mt-4 max-w-[66ch] text-sm leading-relaxed text-[#AAB7C8]">
              {technicalFile.intended_purpose}
            </p>

            <div className="mt-5 flex flex-wrap items-center gap-2 font-mono text-xs text-[#D9E0E8]/80 tabular-nums">
              <span>{technicalFile.file_id}</span>
              <span aria-hidden="true" className="text-[#AAB7C8]/50">·</span>
              <span>v{technicalFile.system_version}</span>
              <span aria-hidden="true" className="text-[#AAB7C8]/50">·</span>
              <span>format: {ingestionReport.detected_format.toUpperCase()}</span>
              <span aria-hidden="true" className="text-[#AAB7C8]/50">·</span>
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
              className="inline-flex items-center gap-1.5 rounded-[10px] border border-[#AAB7C8]/30 bg-[#080F1D]/75 px-3.5 py-2 font-nav text-xs font-medium text-[#D9E0E8] whitespace-nowrap backdrop-blur-sm transition-colors hover:border-[#C8A96B] hover:text-[#F4F3EF] disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5 text-[#C8A96B]" strokeWidth={1.6} />
              {verifying ? "Verifying..." : "Verify Integrity"}
            </button>
            <button
              type="button"
              onClick={() => void handleSignManifest()}
              disabled={signing || !technicalFile.evidence_packet}
              className="inline-flex items-center gap-1.5 rounded-[10px] border border-[#AAB7C8]/30 bg-[#080F1D]/75 px-3.5 py-2 font-nav text-xs font-medium text-[#D9E0E8] whitespace-nowrap backdrop-blur-sm transition-colors hover:border-[#C8A96B] hover:text-[#F4F3EF] disabled:opacity-50"
            >
              <KeyRound className="h-3.5 w-3.5 text-[#C8A96B]" strokeWidth={1.6} />
              {signing ? "Working..." : "Sign (Ed25519)"}
            </button>
            <button
              type="button"
              onClick={onSaveSnapshot}
              className="rounded-[10px] border border-[#AAB7C8]/30 bg-[#080F1D]/75 px-3.5 py-2 font-nav text-xs font-medium text-[#D9E0E8] whitespace-nowrap backdrop-blur-sm transition-colors hover:border-[#C8A96B] hover:text-[#F4F3EF]"
            >
              Save Snapshot
            </button>
            <button
              type="button"
              onClick={onJumpToPipeline}
              className="cd-btn-gold inline-flex items-center gap-1.5 px-4 py-2 text-xs whitespace-nowrap"
            >
              Edit Traces
              <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.7} />
            </button>
          </div>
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
      <section className="cd-glass grid grid-cols-2 divide-y divide-cd-border/70 px-6 py-6 sm:grid-cols-5 sm:divide-x sm:divide-y-0">
        <div className="pb-4 sm:pr-5 sm:pb-0">
          <div className="font-mono text-[11px] tracking-[0.06em] text-cd-platinum">Runtime events</div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-cd-ivory">
            {totalEvents}
          </div>
          <div className="mt-1 text-xs text-cd-muted">
            {ingestionReport.malformed_records} malformed · {ingestionReport.duplicate_count} dup
          </div>
        </div>
        <div className="pb-4 pl-4 sm:px-5 sm:pb-0">
          <div className="font-mono text-[11px] tracking-[0.06em] text-cd-platinum">Ingestion quality</div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-cd-ivory">
            {ingestionReport.quality_score}%
          </div>
          <div className="mt-1 text-xs text-cd-muted">
            {ingestionReport.issues.length} issue(s) logged
          </div>
        </div>
        <div className="pt-4 sm:px-5 sm:pt-0">
          <div className="font-mono text-[11px] tracking-[0.06em] text-cd-platinum">Oversight actions</div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-cd-ivory">
            {oversightActions}
          </div>
          <div className="mt-1 text-xs text-cd-muted">Article 14 records</div>
        </div>
        <button
          type="button"
          onClick={onJumpToRisk}
          className="pt-4 pl-4 text-left transition-colors hover:text-cd-gold sm:px-5 sm:pt-0"
        >
          <div className="font-mono text-[11px] tracking-[0.06em] text-cd-platinum">Open risks</div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-cd-gold">
            {openRisks}
          </div>
          <div className="mt-1 text-xs text-cd-muted">Risk register entries</div>
        </button>
        <div className="col-span-2 pt-4 sm:col-span-1 sm:pl-5 sm:pt-0">
          <div className="font-mono text-[11px] tracking-[0.06em] text-cd-platinum">Annex IV gaps</div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-cd-ivory">
            {addressedGaps}/{totalGaps}
          </div>
          <div className="mt-1 text-xs text-cd-muted">Reviewed by team</div>
        </div>
      </section>

      {/* Main Split: Article Coverage Matrix + Multi-Framework Traceability */}
      <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
        <div className="space-y-10 lg:col-span-8">
          <section className="cd-glass p-6 sm:p-7">
            <div className="flex items-baseline justify-between gap-4 border-b border-cd-border/80 pb-4">
              <div>
                <h2 className="font-heading text-2xl font-semibold text-cd-ivory">
                  EU AI Act Article Coverage Matrix
                </h2>
                <p className="mt-1 text-xs text-cd-platinum">
                  Distinguishes detected, inferred, missing, and review-required evidence.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onJumpToEvidence()}
                className="font-nav text-xs font-medium text-cd-gold whitespace-nowrap hover:underline"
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
            <section className="cd-glass p-6 sm:p-7">
              <div className="flex flex-wrap items-end justify-between gap-4 border-b border-cd-border/80 pb-4">
                <div>
                  <h2 className="font-heading text-2xl font-semibold text-cd-ivory">
                    Cross-Framework Traceability
                  </h2>
                  <p className="mt-1 text-xs text-cd-platinum">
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

      {/* 05 · The Light Realm — Signature Contrast Section */}
      <section className="relative overflow-hidden rounded-[16px] border border-[#D5D1C7] bg-[#F4F3EF] text-[#080F1D]">
        <img
          src={lightRealmHorizonImg}
          alt="Sunlit Cloud Dynasty architectural horizon above clouds"
          referrerPolicy="no-referrer"
          className="pointer-events-none absolute inset-0 h-full w-full object-cover opacity-55"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#F4F3EF]/96 via-[#F4F3EF]/86 to-[#F4F3EF]/55"
        />

        <div className="relative z-10 grid grid-cols-1 gap-10 px-7 py-12 sm:px-10 sm:py-14 lg:grid-cols-12 lg:items-center">
          <div className="space-y-4 lg:col-span-5">
            <div className="font-mono text-[11px] tracking-[0.2em] text-[#8A6623] uppercase">
              A Different Dimension · 05
            </div>
            <h2 className="font-heading text-3xl font-semibold leading-tight tracking-tight text-[#080F1D] sm:text-4xl">
              Not everything extraordinary lives in darkness.
            </h2>
            <p className="font-display text-2xl italic text-[#234975]">
              Some things are born in light.
            </p>
            <p className="max-w-[46ch] text-sm leading-relaxed text-[#4A586B]">
              A space dedicated to clarity, imagination, and the limitless possibilities of
              sovereign creation—turning raw telemetry into transparent, audit-ready documentation.
            </p>
            <div className="pt-2">
              <button
                type="button"
                onClick={() => onJumpToFile()}
                className="inline-flex items-center gap-2 rounded-[10px] border border-[#080F1D]/20 bg-[#080F1D] px-5 py-2.5 font-nav text-xs font-medium tracking-[0.04em] text-[#F4F3EF] transition-colors hover:bg-[#1C2738]"
              >
                Discover the Vision
                <ExternalLink className="h-3.5 w-3.5 text-[#C8A96B]" strokeWidth={1.6} />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 divide-y divide-[#080F1D]/12 border-t border-[#080F1D]/12 sm:grid-cols-2 sm:gap-x-8 sm:divide-y-0 lg:col-span-7 lg:border-t-0">
            {SEVEN_PILLARS.map((pillar) => {
              const handlePillar = () => {
                if (pillar.target === "pipeline") onJumpToPipeline();
                else if (pillar.target === "evidence") onJumpToEvidence();
                else if (pillar.target === "risk") onJumpToRisk();
                else if (pillar.target === "file") onJumpToFile();
              };
              const content = (
                <div className="flex items-baseline justify-between gap-4 border-b border-[#080F1D]/12 py-3.5">
                  <div className="flex items-baseline gap-3">
                    <span className="font-mono text-xs text-[#8A6623] tabular-nums">
                      {pillar.num}
                    </span>
                    <div>
                      <div className="font-heading text-lg font-semibold leading-snug text-[#080F1D]">
                        {pillar.title}
                      </div>
                      <div className="text-xs text-[#4A586B]">{pillar.subtitle}</div>
                    </div>
                  </div>
                  {pillar.target && (
                    <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#8A6623]" strokeWidth={1.5} />
                  )}
                </div>
              );
              return pillar.target ? (
                <button
                  key={pillar.num}
                  type="button"
                  onClick={handlePillar}
                  className="text-left transition-opacity hover:opacity-75"
                >
                  {content}
                </button>
              ) : (
                <div key={pillar.num}>{content}</div>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
