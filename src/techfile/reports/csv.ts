/**
 * RFC-4180 CSV builders (evidence packet, risk register, compliance gaps)
 * with spreadsheet formula-injection neutralization.
 */

import type { RiskItem, TechnicalFile } from "../models";
import { toCsv } from "./helpers";

export function buildEvidenceCsv(tf: TechnicalFile): string {
  const items = tf.evidence_packet?.items ?? [];
  return toCsv(
    [
      "item_id",
      "title",
      "category",
      "provenance",
      "event_count",
      "articles",
      "annex_sections",
      "integrity_hash",
      "contradictions",
    ],
    items.map((item) => {
      const details = item.details as Record<string, unknown>;
      return [
        item.item_id,
        item.title,
        item.category,
        item.provenance ?? "inferred",
        item.total_source_events ?? details.count ?? item.source_events.length,
        item.articles.join("; "),
        item.annex_sections.join("; "),
        item.integrity_hash ?? "",
        (item.contradictions ?? []).join("; "),
      ];
    })
  );
}

export function buildRisksCsv(risks: RiskItem[]): string {
  return toCsv(
    [
      "risk_id",
      "title",
      "category",
      "provenance",
      "probability",
      "impact",
      "inherent_score",
      "severity",
      "residual_score",
      "status",
      "owner",
      "review_date",
      "mitigation",
      "source_event_ids",
    ],
    risks.map((r) => [
      r.risk_id,
      r.title,
      r.category,
      r.provenance,
      r.probability,
      r.impact,
      r.inherent_score,
      r.severity,
      r.residual_score ?? "",
      r.status,
      r.owner,
      r.review_date,
      r.mitigation,
      r.source_event_ids.join("; "),
    ])
  );
}

export function buildGapsCsv(tf: TechnicalFile): string {
  const rows: unknown[][] = [];
  for (const sec of tf.sections) {
    const addressed = new Set(sec.addressed_gaps ?? []);
    if (sec.gaps.length === 0) {
      rows.push([
        sec.section_id,
        sec.title,
        Math.round(sec.completeness * 100),
        sec.provenance ?? "inferred",
        "no_gaps_flagged",
        "",
      ]);
    } else {
      for (const gap of sec.gaps) {
        rows.push([
          sec.section_id,
          sec.title,
          Math.round(sec.completeness * 100),
          sec.provenance ?? "inferred",
          addressed.has(gap) ? "addressed" : "open",
          gap,
        ]);
      }
    }
  }
  return toCsv(
    ["section_id", "section_title", "completeness_pct", "provenance", "gap_status", "gap_description"],
    rows
  );
}
