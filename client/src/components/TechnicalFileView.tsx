import React, { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";
import type { TechnicalFile, TechnicalFileSection } from "../../../src/techfile/models";

interface TechnicalFileViewProps {
  technicalFile: TechnicalFile;
  markdown: string;
  initialSectionId?: string;
  onUpdateSection: (
    sectionId: string,
    updates: Partial<Pick<TechnicalFileSection, "reviewer_notes" | "addressed_gaps">>
  ) => void;
}

export function TechnicalFileView({
  technicalFile,
  markdown,
  initialSectionId,
  onUpdateSection,
}: TechnicalFileViewProps) {
  const [mode, setMode] = useState<"editor" | "markdown">("editor");
  const [activeId, setActiveId] = useState(
    initialSectionId || technicalFile.sections[0]?.section_id || "S1"
  );
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (initialSectionId) {
      setActiveId(initialSectionId);
      setMode("editor");
    }
  }, [initialSectionId]);

  const activeSection =
    technicalFile.sections.find((s) => s.section_id === activeId) ?? technicalFile.sections[0];

  const handleToggleGap = (section: TechnicalFileSection, gap: string) => {
    const current = new Set(section.addressed_gaps ?? []);
    if (current.has(gap)) {
      current.delete(gap);
    } else {
      current.add(gap);
    }
    onUpdateSection(section.section_id, { addressed_gaps: Array.from(current) });
  };

  const handleCopyMarkdown = async () => {
    await navigator.clipboard.writeText(markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="cd-reveal space-y-6">
      <div className="flex flex-col justify-between gap-4 border-b border-cd-border pb-5 md:flex-row md:items-end">
        <div>
          <div className="font-mono text-[11px] tracking-[0.18em] text-cd-gold uppercase">
            02 · The Identity
          </div>
          <h1 className="mt-1.5 font-heading text-3xl font-semibold tracking-tight text-cd-ivory sm:text-4xl">
            Annex IV Technical File
          </h1>
          <p className="mt-1.5 text-sm text-cd-platinum">
            Review auto-populated evidence, resolve flagged documentation gaps, and add provider
            narrative before exporting PDF, DOCX, Markdown, or JSON.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 rounded-[12px] border border-cd-border bg-cd-surface p-1 shrink-0">
          <button
            type="button"
            onClick={() => setMode("editor")}
            className={`rounded-[9px] px-3 py-1.5 font-nav text-xs font-medium whitespace-nowrap transition-colors ${
              mode === "editor"
                ? "bg-cd-gold-btn text-[#030509]"
                : "text-cd-platinum hover:text-cd-ivory"
            }`}
          >
            Section Review
          </button>
          <button
            type="button"
            onClick={() => setMode("markdown")}
            className={`rounded-[9px] px-3 py-1.5 font-nav text-xs font-medium whitespace-nowrap transition-colors ${
              mode === "markdown"
                ? "bg-cd-gold-btn text-[#030509]"
                : "text-cd-platinum hover:text-cd-ivory"
            }`}
          >
            Compiled Markdown
          </button>
        </div>
      </div>

      {mode === "editor" && activeSection ? (
        <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
          {/* Section Navigator */}
          <nav className="divide-y divide-cd-border border-t border-b border-cd-border lg:col-span-4 lg:self-start">
            {technicalFile.sections.map((sec) => {
              const isSelected = sec.section_id === activeSection.section_id;
              const openGaps = sec.gaps.filter(
                (g) => !(sec.addressed_gaps ?? []).includes(g)
              ).length;
              return (
                <button
                  key={sec.section_id}
                  type="button"
                  onClick={() => setActiveId(sec.section_id)}
                  className={`flex w-full items-start justify-between gap-3 px-3 py-3 text-left transition-colors ${
                    isSelected
                      ? "bg-cd-surface text-cd-gold"
                      : "text-cd-silver hover:bg-cd-surface/60"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium leading-snug">{sec.title}</div>
                    <div className="mt-0.5 font-mono text-[11px] tabular-nums text-cd-platinum">
                      {Math.round(sec.completeness * 100)}% trace coverage
                      {openGaps > 0 ? ` · ${openGaps} open gap${openGaps > 1 ? "s" : ""}` : " · reviewed"}
                    </div>
                  </div>
                </button>
              );
            })}
          </nav>

          {/* Active Section Workbench */}
          <article className="space-y-6 lg:col-span-8">
            <div className="border-b border-cd-border pb-4">
              <div className="font-mono text-xs tabular-nums text-cd-gold">
                Section {activeSection.section_id} · Estimated trace coverage:{" "}
                {Math.round(activeSection.completeness * 100)}%
              </div>
              <h2 className="mt-1.5 font-heading text-3xl font-semibold text-cd-ivory">
                {activeSection.title}
              </h2>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-cd-platinum">
                Auto-populated from runtime traces
              </h3>
              <pre className="mt-2 whitespace-pre-wrap font-sans text-sm leading-relaxed text-cd-silver">
                {activeSection.content.replace(/\*\*/g, "")}
              </pre>
            </div>

            {activeSection.gaps.length > 0 && (
              <div className="border-t border-cd-border pt-5">
                <h3 className="text-xs font-semibold text-cd-gold">
                  Required manual documentation checklist
                </h3>
                <ul className="mt-3 space-y-2.5">
                  {activeSection.gaps.map((gap) => {
                    const checked = (activeSection.addressed_gaps ?? []).includes(gap);
                    return (
                      <li key={gap}>
                        <label className="flex cursor-pointer items-start gap-3 text-sm text-cd-silver">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => handleToggleGap(activeSection, gap)}
                            className="mt-1 h-4 w-4 accent-cd-gold"
                          />
                          <span className={checked ? "text-cd-platinum line-through" : ""}>
                            {gap}
                          </span>
                        </label>
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}

            <div className="border-t border-cd-border pt-5">
              <label
                htmlFor="reviewer-narrative"
                className="block text-xs font-semibold text-cd-gold"
              >
                Provider &amp; Reviewer Narrative
              </label>
              <p className="mt-1 text-xs text-cd-platinum">
                Included automatically in exported Markdown, JSON, DOCX, and PDF reports.
              </p>
              <textarea
                id="reviewer-narrative"
                rows={5}
                value={activeSection.reviewer_notes ?? ""}
                onChange={(e) =>
                  onUpdateSection(activeSection.section_id, { reviewer_notes: e.target.value })
                }
                placeholder="Document design rationale, applied ISO/IEC standards, risk mitigation references, or sign-off notes for this section..."
                className="mt-2.5 w-full rounded-md border border-cd-border bg-cd-surface p-3.5 text-sm leading-relaxed text-cd-ivory focus:border-cd-gold focus:outline-none"
              />
            </div>

            {activeSection.evidence_refs.length > 0 && (
              <div className="border-t border-cd-border pt-4 text-xs text-cd-platinum">
                Linked evidence items:{" "}
                <span className="font-mono text-cd-silver">
                  {activeSection.evidence_refs.join(" · ")}
                </span>
              </div>
            )}
          </article>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="flex justify-end">
            <button
              type="button"
              onClick={handleCopyMarkdown}
              className="inline-flex items-center gap-1.5 rounded-md border border-cd-border bg-cd-elevated px-3 py-1.5 text-xs font-medium text-cd-silver hover:border-cd-gold"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-cd-gold" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5 text-cd-gold" />
                  Copy Markdown
                </>
              )}
            </button>
          </div>
          <pre className="max-h-[70vh] overflow-auto rounded-lg border border-cd-border bg-cd-surface p-5 font-mono text-xs leading-relaxed text-cd-silver">
            {markdown}
          </pre>
        </div>
      )}
    </div>
  );
}
