import React, { useMemo, useState } from "react";
import { ChevronLeft, ChevronRight, Search, ShieldAlert, X } from "lucide-react";
import type {
  AIActMapping,
  OversightActionStatus,
  OversightDecisionRecord,
  TechnicalFile,
  TraceEvent,
} from "../../../src/techfile/models";

interface EvidenceViewProps {
  technicalFile: TechnicalFile;
  events: TraceEvent[];
  mappings: AIActMapping[];
  oversightNotes: Record<string, string>;
  oversightDecisions: Record<string, OversightDecisionRecord>;
  onUpdateOversightNote: (eventId: string, note: string) => void;
  onRecordOversightDecision: (
    eventId: string,
    status: OversightActionStatus,
    operator: string,
    note: string
  ) => void;
  initialFilter?: string;
  onSelectEvent: (event: TraceEvent, mapping?: AIActMapping) => void;
}

export function EvidenceView({
  technicalFile,
  events,
  mappings,
  oversightNotes,
  oversightDecisions,
  onUpdateOversightNote,
  onRecordOversightDecision,
  initialFilter = "",
  onSelectEvent,
}: EvidenceViewProps) {
  const [subView, setSubView] = useState<"packet" | "events" | "oversight">(
    initialFilter ? "events" : "packet"
  );
  const [searchQuery, setSearchQuery] = useState(initialFilter);
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<10 | 25 | 50>(10);
  const [operatorName, setOperatorName] = useState("compliance-reviewer");

  const mappingByEventId = useMemo(() => {
    const map = new Map<string, AIActMapping>();
    for (const m of mappings) {
      for (const id of m.event_ids) map.set(id, m);
    }
    return map;
  }, [mappings]);

  const categories = useMemo(
    () => Array.from(new Set(events.map((e) => e.category))).sort(),
    [events]
  );

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (categoryFilter !== "all" && ev.category !== categoryFilter) return false;
      if (!q) return true;
      const m = mappingByEventId.get(ev.event_id);
      const articlesText = (m?.articles ?? []).join(" ").toLowerCase();
      return (
        ev.event_id.toLowerCase().includes(q) ||
        ev.category.toLowerCase().includes(q) ||
        ev.source.toLowerCase().includes(q) ||
        ev.message.toLowerCase().includes(q) ||
        articlesText.includes(q)
      );
    });
  }, [events, categoryFilter, searchQuery, mappingByEventId]);

  const totalPages = Math.max(1, Math.ceil(filteredEvents.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const startIndex = (safePage - 1) * pageSize;
  const pagedEvents = useMemo(
    () => filteredEvents.slice(startIndex, startIndex + pageSize),
    [filteredEvents, startIndex, pageSize]
  );

  const oversightEvents = useMemo(() => {
    return events.filter((ev) => {
      const m = mappingByEventId.get(ev.event_id);
      return (
        Boolean(ev.human_action) ||
        ev.category === "human_oversight" ||
        ev.category === "override" ||
        (m?.contradictions?.length ?? 0) > 0
      );
    });
  }, [events, mappingByEventId]);

  const filteredItems = useMemo(() => {
    const items = technicalFile.evidence_packet?.items ?? [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.articles.join(" ").toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q)
    );
  }, [technicalFile.evidence_packet, searchQuery]);

  const packet = technicalFile.evidence_packet;

  return (
    <div className="cd-reveal space-y-6">
      <div className="flex flex-col justify-between gap-4 border-b border-cd-border pb-5 md:flex-row md:items-end">
        <div>
          <div className="font-mono text-[11px] tracking-[0.18em] text-cd-gold uppercase">
            06 · The Legacy
          </div>
          <h1 className="mt-1.5 font-heading text-3xl font-semibold tracking-tight text-cd-ivory sm:text-4xl">
            Evidence Packet &amp; Oversight Queue
          </h1>
          <div className="mt-1.5 flex flex-wrap items-center gap-2 font-mono text-xs text-cd-platinum tabular-nums">
            <span>{packet?.packet_id ?? "No packet"}</span>
            <span aria-hidden="true">·</span>
            <span>{packet?.items.length ?? 0} evidence groups</span>
            <span aria-hidden="true">·</span>
            <span>{oversightEvents.length} oversight / review items</span>
          </div>
        </div>

        <div className="inline-flex items-center gap-1 rounded-[12px] border border-cd-border bg-cd-surface p-1 shrink-0">
          <button
            type="button"
            onClick={() => setSubView("packet")}
            className={`rounded-[9px] px-3 py-1.5 font-nav text-xs font-medium whitespace-nowrap transition-colors ${
              subView === "packet"
                ? "bg-cd-gold-btn text-[#030509]"
                : "text-cd-platinum hover:text-cd-ivory"
            }`}
          >
            Grouped Evidence
          </button>
          <button
            type="button"
            onClick={() => setSubView("oversight")}
            className={`rounded-[9px] px-3 py-1.5 font-nav text-xs font-medium whitespace-nowrap transition-colors ${
              subView === "oversight"
                ? "bg-cd-gold-btn text-[#030509]"
                : "text-cd-platinum hover:text-cd-ivory"
            }`}
          >
            Oversight ({oversightEvents.length})
          </button>
          <button
            type="button"
            onClick={() => setSubView("events")}
            className={`rounded-[9px] px-3 py-1.5 font-nav text-xs font-medium whitespace-nowrap transition-colors ${
              subView === "events"
                ? "bg-cd-gold-btn text-[#030509]"
                : "text-cd-platinum hover:text-cd-ivory"
            }`}
          >
            Event Log ({filteredEvents.length})
          </button>
        </div>
      </div>

      {subView !== "oversight" && (
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-cd-platinum" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Filter by article (e.g. Article 14), category, source, or event text..."
              className="w-full rounded-md border border-cd-border bg-cd-surface py-2 pr-9 pl-9 text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => {
                  setSearchQuery("");
                  setPage(1);
                }}
                aria-label="Clear filter"
                className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-0.5 text-cd-platinum hover:text-cd-ivory"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {subView === "events" && (
            <select
              aria-label="Filter by category"
              value={categoryFilter}
              onChange={(e) => {
                setCategoryFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-md border border-cd-border bg-cd-surface px-3 py-2 text-xs text-cd-silver focus:border-cd-gold focus:outline-none"
            >
              <option value="all">All categories</option>
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat.replace(/_/g, " ")}
                </option>
              ))}
            </select>
          )}
        </div>
      )}

      {subView === "packet" && (
        <div className="divide-y divide-cd-border border-t border-b border-cd-border">
          {filteredItems.length === 0 ? (
            <div className="py-12 text-center text-sm text-cd-platinum">
              No evidence items match your current filter.
            </div>
          ) : (
            filteredItems.map((item) => {
              const details = item.details as Record<string, unknown>;
              const sources = Array.isArray(details.sources) ? (details.sources as string[]) : [];
              const humanActions = Array.isArray(details.human_actions)
                ? (details.human_actions as string[])
                : [];
              return (
                <article key={item.item_id} className="py-6">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <h2 className="text-base font-semibold text-cd-ivory">{item.title}</h2>
                    <span className="font-mono text-xs tabular-nums text-cd-gold">
                      {item.item_id} · {item.provenance.replace(/_/g, " ")}
                    </span>
                  </div>
                  <p className="mt-1.5 max-w-[75ch] text-sm text-cd-silver">{item.summary}</p>
                  <div className="mt-2 break-all font-mono text-[11px] text-cd-platinum">
                    SHA-256: {item.integrity_hash}
                  </div>

                  {item.contradictions && item.contradictions.length > 0 && (
                    <div className="mt-3 text-xs text-cd-gold">
                      Verification flags: {item.contradictions.join(" · ")}
                    </div>
                  )}

                  <dl className="mt-4 grid grid-cols-1 gap-x-8 gap-y-3 text-xs sm:grid-cols-3">
                    <div>
                      <dt className="text-cd-platinum">Mapped EU AI Act Articles</dt>
                      <dd className="mt-1 text-cd-ivory">{item.articles.join(" · ")}</dd>
                    </div>
                    <div>
                      <dt className="text-cd-platinum">Annex IV Sections</dt>
                      <dd className="mt-1 text-cd-ivory">
                        {item.annex_sections.map((s) => `§${s.split(".")[0]}`).join(" · ")}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-cd-platinum">Sources &amp; Actions</dt>
                      <dd className="mt-1 text-cd-silver">
                        {sources.join(", ") || "—"}
                        {humanActions.length > 0 ? ` · Actions: ${humanActions.join(", ")}` : ""}
                      </dd>
                    </div>
                  </dl>
                </article>
              );
            })
          )}
        </div>
      )}

      {subView === "oversight" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-cd-border pb-4 text-xs">
            <span className="text-cd-platinum">
              Record approve, reject, or escalate decisions with operator attribution. Decisions are
              saved locally and included in exported reports.
            </span>
            <label className="inline-flex items-center gap-2 text-cd-silver">
              <span>Reviewer ID</span>
              <input
                type="text"
                value={operatorName}
                onChange={(e) => setOperatorName(e.target.value)}
                placeholder="operator-id"
                className="w-44 rounded border border-cd-border bg-cd-surface px-2.5 py-1 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
              />
            </label>
          </div>

          <div className="divide-y divide-cd-border border-t border-b border-cd-border">
            {oversightEvents.length === 0 ? (
              <div className="py-12 text-center text-sm text-cd-platinum">
                No human oversight actions, overrides, or contradictions detected in this trace
                batch.
              </div>
            ) : (
              oversightEvents.map((ev) => {
                const m = mappingByEventId.get(ev.event_id);
                const decision = oversightDecisions[ev.event_id];
                const noteVal = oversightNotes[ev.event_id] ?? "";
                const statusLabel = decision?.status ?? "pending";
                return (
                  <article key={ev.event_id} className="space-y-3 py-5">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => onSelectEvent(ev, m)}
                        className="text-left text-sm font-semibold text-cd-ivory hover:text-cd-gold"
                      >
                        {ev.message}
                      </button>
                      <span className="font-mono text-xs text-cd-gold tabular-nums">
                        {ev.event_id} · status: {statusLabel} · action: {ev.human_action ?? "review"}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-cd-platinum">
                      <span>Operator: {ev.user_id ?? "unrecorded"}</span>
                      <span aria-hidden="true">·</span>
                      <span>Model: {ev.model_version ?? "unspecified"}</span>
                      <span aria-hidden="true">·</span>
                      <span>Decision: {ev.decision ?? "none"}</span>
                    </div>
                    {m?.contradictions && m.contradictions.length > 0 && (
                      <div className="text-xs text-cd-gold">
                        Attention: {m.contradictions.join(" · ")}
                      </div>
                    )}
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                      <input
                        type="text"
                        value={noteVal}
                        onChange={(e) => onUpdateOversightNote(ev.event_id, e.target.value)}
                        placeholder="Record reviewer rationale or accountability sign-off note..."
                        className="flex-1 rounded-md border border-cd-border bg-cd-surface px-3 py-2 text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
                      />
                      <div className="flex items-center gap-1.5 shrink-0">
                        {(["approved", "rejected", "escalated"] as OversightActionStatus[]).map(
                          (st) => {
                            const active = decision?.status === st;
                            const label =
                              st === "approved"
                                ? "Approve"
                                : st === "rejected"
                                ? "Reject"
                                : "Escalate";
                            return (
                              <button
                                key={st}
                                type="button"
                                onClick={() =>
                                  onRecordOversightDecision(
                                    ev.event_id,
                                    st,
                                    operatorName.trim() || "unassigned",
                                    noteVal
                                  )
                                }
                                className={`rounded border px-2.5 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                                  active
                                    ? "border-cd-gold bg-cd-gold-btn text-[#030509]"
                                    : "border-cd-border bg-cd-surface text-cd-silver hover:border-cd-gold hover:text-cd-ivory"
                                }`}
                              >
                                {label}
                              </button>
                            );
                          }
                        )}
                      </div>
                    </div>

                    {decision?.history && decision.history.length > 0 && (
                      <ul className="space-y-1 border-t border-cd-border pt-2 font-mono text-[11px] text-cd-platinum">
                        {decision.history
                          .slice()
                          .reverse()
                          .slice(0, 3)
                          .map((h, i) => (
                            <li key={`${h.timestamp}-${i}`} className="flex flex-wrap gap-2">
                              <span className="text-cd-silver">{h.status.toUpperCase()}</span>
                              <span aria-hidden="true">·</span>
                              <span>{h.operator}</span>
                              <span aria-hidden="true">·</span>
                              <span className="tabular-nums">
                                {h.timestamp.slice(0, 19).replace("T", " ")}Z
                              </span>
                              {h.note && (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span className="font-sans text-cd-platinum">{h.note}</span>
                                </>
                              )}
                            </li>
                          ))}
                      </ul>
                    )}
                  </article>
                );
              })
            )}
          </div>
        </div>
      )}

      {subView === "events" && (
        <div className="space-y-3">
          <div className="overflow-x-auto border-t border-b border-cd-border">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-cd-border text-cd-gold">
                <tr>
                  <th className="py-3 pr-4 font-semibold">Event ID</th>
                  <th className="py-3 pr-4 font-semibold">Timestamp</th>
                  <th className="py-3 pr-4 font-semibold">Category</th>
                  <th className="py-3 pr-4 font-semibold">Provenance</th>
                  <th className="py-3 pr-4 font-semibold">Articles</th>
                  <th className="py-3 font-semibold">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cd-border">
                {pagedEvents.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-sm text-cd-platinum">
                      No events match your current filters.
                    </td>
                  </tr>
                ) : (
                  pagedEvents.map((ev) => {
                    const mapping = mappingByEventId.get(ev.event_id);
                    return (
                      <tr
                        key={ev.event_id}
                        onClick={() => onSelectEvent(ev, mapping)}
                        className="cursor-pointer transition-colors hover:bg-cd-surface"
                      >
                        <td className="py-3 pr-4 font-mono whitespace-nowrap text-cd-gold">
                          {ev.event_id}
                        </td>
                        <td className="py-3 pr-4 font-mono whitespace-nowrap tabular-nums text-cd-platinum">
                          {ev.timestamp_status === "valid" && ev.timestamp
                            ? new Date(ev.timestamp).toLocaleTimeString([], {
                                hour: "2-digit",
                                minute: "2-digit",
                                second: "2-digit",
                              })
                            : ev.timestamp_status ?? "missing"}
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap text-cd-silver">
                          {ev.category.replace(/_/g, " ")}
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap text-cd-platinum">
                          {(mapping?.provenance ?? "inferred").replace(/_/g, " ")}
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap text-cd-silver">
                          {(mapping?.articles ?? [])
                            .map((a) => a.split("–")[0].trim())
                            .join(", ")}
                        </td>
                        <td className="max-w-md py-3 text-cd-ivory">
                          <div className="flex items-center gap-2">
                            {ev.risk_flag && (
                              <ShieldAlert
                                className="h-3.5 w-3.5 shrink-0 text-cd-gold"
                                aria-label="Risk flagged"
                              />
                            )}
                            <span className="truncate">{ev.message}</span>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {filteredEvents.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs text-cd-platinum">
              <div className="font-mono tabular-nums">
                Showing {startIndex + 1}–{Math.min(startIndex + pageSize, filteredEvents.length)} of{" "}
                {filteredEvents.length} events
              </div>

              <div className="flex items-center gap-3">
                <label className="inline-flex items-center gap-2">
                  <span>Rows</span>
                  <select
                    aria-label="Rows per page"
                    value={pageSize}
                    onChange={(e) => {
                      setPageSize(Number(e.target.value) as 10 | 25 | 50);
                      setPage(1);
                    }}
                    className="rounded border border-cd-border bg-cd-surface px-2 py-1 font-mono text-xs text-cd-ivory focus:border-cd-gold focus:outline-none"
                  >
                    <option value={10}>10</option>
                    <option value={25}>25</option>
                    <option value={50}>50</option>
                  </select>
                </label>

                <div className="inline-flex items-center gap-1">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    aria-label="Previous page"
                    className="inline-flex items-center gap-1 rounded border border-cd-border bg-cd-surface px-2.5 py-1 text-xs text-cd-silver transition-colors hover:border-cd-gold hover:text-cd-ivory disabled:opacity-40"
                  >
                    <ChevronLeft className="h-3.5 w-3.5" />
                    Prev
                  </button>
                  <span className="px-2 font-mono tabular-nums text-cd-silver">
                    {safePage} / {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    aria-label="Next page"
                    className="inline-flex items-center gap-1 rounded border border-cd-border bg-cd-surface px-2.5 py-1 text-xs text-cd-silver transition-colors hover:border-cd-gold hover:text-cd-ivory disabled:opacity-40"
                  >
                    Next
                    <ChevronRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
