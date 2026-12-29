import React, { useState } from "react";
import { X, ShieldAlert, Check } from "lucide-react";
import type { AIActMapping, TraceEvent } from "../../../src/techfile/models";

interface EventInspectorModalProps {
  event: TraceEvent;
  mapping?: AIActMapping;
  redacted?: boolean;
  onClose: () => void;
}

export function EventInspectorModal({
  event,
  mapping,
  redacted,
  onClose,
}: EventInspectorModalProps) {
  const [viewMode, setViewMode] = useState<"compliance" | "raw">("compliance");

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label={`Event inspection for ${event.event_id}`}
      onClick={onClose}
    >
      <div
        className="flex h-full w-full max-w-xl flex-col border-l border-cd-border bg-cd-surface/95 text-cd-ivory backdrop-blur-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-cd-border px-6 py-5">
          <div className="min-w-0">
            <div className="font-mono text-xs text-cd-gold tabular-nums">
              {event.event_id} ·{" "}
              {event.timestamp_status === "valid" && event.timestamp
                ? new Date(event.timestamp).toLocaleString()
                : `timestamp: ${event.timestamp_status ?? "missing"}`}
            </div>
            <h2 className="mt-1 font-heading text-2xl font-semibold leading-snug text-cd-ivory">
              {event.message}
            </h2>
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-cd-platinum">
              <span>{event.category.replace(/_/g, " ")}</span>
              <span aria-hidden="true">·</span>
              <span>{event.source}</span>
              <span aria-hidden="true">·</span>
              <span>severity: {event.severity}</span>
              <span aria-hidden="true">·</span>
              <span>provenance: {(mapping?.provenance ?? "inferred").replace(/_/g, " ")}</span>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="rounded-md p-2 text-cd-platinum transition-colors hover:bg-cd-elevated hover:text-cd-ivory"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex items-center gap-1 border-b border-cd-border px-6 py-3">
          <button
            type="button"
            onClick={() => setViewMode("compliance")}
            className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
              viewMode === "compliance"
                ? "bg-cd-elevated text-cd-gold"
                : "text-cd-platinum hover:text-cd-ivory"
            }`}
          >
            Compliance Summary
          </button>
          <button
            type="button"
            onClick={() => setViewMode("raw")}
            className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
              viewMode === "raw"
                ? "bg-cd-elevated text-cd-gold"
                : "text-cd-platinum hover:text-cd-ivory"
            }`}
          >
            Raw Trace Payload
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5">
          {viewMode === "compliance" ? (
            <div className="space-y-6">
              {redacted && (
                <div className="flex items-start gap-2.5 border-b border-cd-border pb-4 text-xs text-cd-platinum">
                  <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cd-gold" />
                  <p>
                    Actor and session identifiers in this record are pseudonymized with SHA-256
                    prefixes for safe legal and compliance review outside engineering tooling.
                  </p>
                </div>
              )}

              {mapping?.explanation && (
                <div>
                  <h3 className="text-xs font-semibold text-cd-gold">Mapping Rationale</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-cd-silver">
                    {mapping.explanation}
                  </p>
                </div>
              )}

              {mapping?.contradictions && mapping.contradictions.length > 0 && (
                <div className="border-t border-cd-border pt-4">
                  <h3 className="text-xs font-semibold text-cd-gold">
                    Verification Flags &amp; Contradictions
                  </h3>
                  <ul className="mt-1.5 space-y-1 text-xs text-cd-ivory">
                    {mapping.contradictions.map((c, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cd-gold" />
                        <span>{c}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {event.event_hash && (
                <div className="border-t border-cd-border pt-4">
                  <h3 className="text-xs font-semibold text-cd-gold">Event SHA-256 Digest</h3>
                  <div className="mt-1 break-all font-mono text-[11px] text-cd-platinum">
                    {event.event_hash}
                  </div>
                </div>
              )}

              <div>
                <h3 className="text-xs font-semibold text-cd-gold">Mapped EU AI Act Articles</h3>
                <ul className="mt-2 divide-y divide-cd-border">
                  {(mapping?.articles ?? []).map((art) => (
                    <li key={art} className="py-2 text-sm text-cd-ivory">
                      {art}
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-cd-gold">Annex IV Documentation Links</h3>
                <ul className="mt-2 divide-y divide-cd-border">
                  {(mapping?.annex_sections ?? []).map((sec) => (
                    <li key={sec} className="py-2 text-sm text-cd-silver">
                      {sec}
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-cd-gold">Record Attributes</h3>
                <dl className="mt-2 grid grid-cols-2 gap-x-6 gap-y-3 text-xs">
                  <div>
                    <dt className="text-cd-platinum">Evidence Classification</dt>
                    <dd className="mt-0.5 font-mono text-cd-ivory">
                      {mapping?.evidence_type ?? "general_log"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-cd-platinum">Mapping Confidence</dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-cd-ivory">
                      {mapping ? `${Math.round(mapping.confidence * 100)}%` : "—"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-cd-platinum">Model Version</dt>
                    <dd className="mt-0.5 font-mono text-cd-ivory">
                      {event.model_version ?? "Not specified"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-cd-platinum">Decision Output</dt>
                    <dd className="mt-0.5 font-mono text-cd-ivory">
                      {event.decision ?? "None"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-cd-platinum">Actor ID</dt>
                    <dd className="mt-0.5 font-mono text-cd-ivory">
                      {event.user_id ?? "None"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-cd-platinum">Session ID</dt>
                    <dd className="mt-0.5 font-mono text-cd-ivory">
                      {event.session_id ?? "None"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-cd-platinum">Human Oversight Action</dt>
                    <dd className="mt-0.5 font-mono text-cd-ivory">
                      {event.human_action ?? "None recorded"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-cd-platinum">Risk Signal Flag</dt>
                    <dd className="mt-0.5 inline-flex items-center gap-1.5 font-mono text-cd-ivory">
                      {event.risk_flag ? (
                        <>
                          <ShieldAlert className="h-3.5 w-3.5 text-cd-gold" />
                          Flagged
                        </>
                      ) : (
                        "None"
                      )}
                    </dd>
                  </div>
                </dl>
              </div>

              {Object.keys(event.metrics).length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold text-cd-gold">Recorded Telemetry Metrics</h3>
                  <dl className="mt-2 divide-y divide-cd-border text-xs">
                    {Object.entries(event.metrics).map(([k, v]) => (
                      <div key={k} className="flex items-center justify-between py-2">
                        <dt className="font-mono text-cd-platinum">{k}</dt>
                        <dd className="font-mono tabular-nums text-cd-ivory">{v}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              )}

              {(event.input_hash || event.output_hash) && (
                <div>
                  <h3 className="text-xs font-semibold text-cd-gold">Trace Integrity Digests</h3>
                  <dl className="mt-2 space-y-2 font-mono text-xs">
                    {event.input_hash && (
                      <div className="flex justify-between gap-4">
                        <dt className="text-cd-platinum">Input hash</dt>
                        <dd className="text-cd-silver">{event.input_hash}</dd>
                      </div>
                    )}
                    {event.output_hash && (
                      <div className="flex justify-between gap-4">
                        <dt className="text-cd-platinum">Output hash</dt>
                        <dd className="text-cd-silver">{event.output_hash}</dd>
                      </div>
                    )}
                  </dl>
                </div>
              )}
            </div>
          ) : (
            <div>
              <p className="mb-3 text-xs text-cd-platinum">
                Engineering trace JSON{redacted ? " (actor/session identifiers redacted)" : ""}.
              </p>
              <pre className="overflow-x-auto rounded-lg border border-cd-border bg-cd-canvas p-4 font-mono text-xs leading-relaxed text-cd-silver">
                {JSON.stringify(event.raw, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
