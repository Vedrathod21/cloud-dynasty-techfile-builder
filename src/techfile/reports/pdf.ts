/**
 * Full Technical File PDF builder with cover page, dynamic table of contents,
 * evidence packet, Annex IV sections, risk register appendix, and oversight notes.
 */

import PDFDocument from "pdfkit";
import type { RiskItem, TechnicalFile } from "../models";
import { CD_BLUE, CD_GOLD, CD_MIDNIGHT, CD_PLATINUM, stampPdfHeadersAndFooters } from "./helpers";

export async function buildPdfBuffer(
  tf: TechnicalFile,
  risks: RiskItem[],
  oversightNotes: Record<string, string>
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const ep = tf.evidence_packet;
    const doc = new PDFDocument({
      size: "A4",
      bufferPages: true,
      margins: { top: 52, bottom: 52, left: 50, right: 50 },
      info: {
        Title: `Technical File — ${tf.system_name}`,
        Author: "Cloud Dynasty TECHFILE BUILDER",
        Subject: `EU AI Act Technical Documentation (${tf.file_id})`,
      },
    });

    const chunks: Buffer[] = [];
    doc.on("data", (chunk: Buffer) => chunks.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    const totalGaps = tf.sections.reduce((acc, s) => acc + s.gaps.length, 0);
    const addressedGaps = tf.sections.reduce((acc, s) => acc + (s.addressed_gaps?.length ?? 0), 0);
    const tocEntries: Array<{ label: string; page: number }> = [];

    const recordPage = (label: string) => {
      const range = doc.bufferedPageRange();
      tocEntries.push({ label, page: range.start + range.count });
    };

    // ---- PAGE 1: COVER PAGE ----
    doc.rect(0, 0, doc.page.width, 14).fill(CD_GOLD);
    doc.moveDown(7);
    doc.font("Helvetica-Bold").fontSize(11).fillColor(CD_GOLD).text("CLOUD DYNASTY", {
      align: "center",
      characterSpacing: 2,
    });
    doc.moveDown(0.8);
    doc.font("Helvetica-Bold").fontSize(30).fillColor(CD_MIDNIGHT).text("TECHFILE BUILDER", {
      align: "center",
    });
    doc.moveDown(0.4);
    doc
      .font("Helvetica")
      .fontSize(12)
      .fillColor(CD_BLUE)
      .text("EU AI Act Technical File & Audit Evidence Packet", { align: "center" });
    doc.moveDown(0.4);
    doc
      .font("Helvetica-Oblique")
      .fontSize(10)
      .fillColor(CD_GOLD)
      .text("Beyond Boundaries. Beyond Time.", { align: "center" });

    doc.moveDown(2.5);
    doc.moveTo(90, doc.y).lineTo(doc.page.width - 90, doc.y).lineWidth(1).strokeColor(CD_GOLD).stroke();
    doc.moveDown(1.8);

    const coverMeta: Array<[string, string]> = [
      ["File ID", tf.file_id],
      ["AI System", tf.system_name],
      ["System Version", tf.system_version],
      ["Provider", tf.provider],
      ["Intended Purpose", tf.intended_purpose.slice(0, 180)],
      ["Generated (UTC)", tf.generated_at],
      ["Identifier Redaction", ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"],
      ["Documentation Gaps", `${addressedGaps} addressed / ${totalGaps} total`],
      ["Manifest Root SHA-256", ep?.manifest_root_hash ?? "N/A"],
    ];

    for (const [label, value] of coverMeta) {
      doc
        .font("Helvetica-Bold")
        .fontSize(9.5)
        .fillColor(CD_GOLD)
        .text(`${label}: `, 65, doc.y, { continued: true, width: doc.page.width - 130 })
        .font("Helvetica")
        .fillColor("#1a1a1a")
        .text(String(value));
      doc.moveDown(0.4);
    }

    doc
      .font("Helvetica")
      .fontSize(8)
      .fillColor("#666666")
      .text(
        "Cloud Dynasty — Built on Vision. United by Purpose. Defined by Infinity.",
        50,
        doc.page.height - 70,
        { align: "center", width: doc.page.width - 100 }
      );

    // ---- PAGE 2: PLACEHOLDER TOC ----
    doc.addPage();
    const tocPageIndex = doc.bufferedPageRange().start + doc.bufferedPageRange().count - 1;
    doc.font("Helvetica-Bold").fontSize(16).fillColor(CD_MIDNIGHT).text("Table of Contents");
    doc.moveDown(0.4);
    doc.moveTo(50, doc.y).lineTo(545, doc.y).lineWidth(0.75).strokeColor(CD_GOLD).stroke();
    doc.moveDown(0.8);
    const tocBodyY = doc.y;
    doc.y = tocBodyY + 180;

    // ---- EXECUTIVE SUMMARY & EVIDENCE PACKET ----
    recordPage("Executive Summary & Evidence Packet");
    doc.font("Helvetica-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Executive Summary & Evidence Packet");
    doc.moveDown(0.3);

    if (ep) {
      const stats = ep.summary_stats as Record<string, unknown>;
      doc
        .font("Helvetica")
        .fontSize(9.5)
        .fillColor("#1a1a1a")
        .text(
          `Packet ID: ${ep.packet_id} · Total Events: ${String(stats.total_events ?? 0)} · ` +
            `Evidence Groups: ${ep.items.length} · Oversight Actions: ${String(stats.oversight_actions ?? 0)} · ` +
            `Risk Flags: ${String(stats.risk_flags ?? 0)}`
        );
      doc.moveDown(0.5);

      for (const item of ep.items) {
        doc.font("Helvetica-Bold").fontSize(10.5).fillColor(CD_GOLD).text(item.title);
        doc
          .font("Helvetica")
          .fontSize(8.5)
          .fillColor("#1a1a1a")
          .text(`ID: ${item.item_id} · Provenance: ${item.provenance ?? "inferred"} · Category: ${item.category}`)
          .text(`Articles: ${item.articles.join(", ")}`)
          .text(`Annex IV: ${item.annex_sections.join(", ")}`)
          .text(item.summary)
          .font("Helvetica-Oblique")
          .fontSize(7.5)
          .fillColor("#555555")
          .text(`SHA-256: ${item.integrity_hash ?? ""}`);
        doc.moveDown(0.45);
      }
    }

    // ---- ANNEX IV SECTIONS ----
    doc.addPage();
    recordPage("Annex IV Technical Documentation (S1–S9)");
    doc.font("Helvetica-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Annex IV Technical Documentation");
    doc.moveDown(0.4);

    for (const sec of tf.sections) {
      doc.font("Helvetica-Bold").fontSize(11).fillColor(CD_GOLD).text(sec.title);
      doc
        .font("Helvetica")
        .fontSize(8)
        .fillColor("#555555")
        .text(
          `Evidence-driven completeness: ${(sec.completeness * 100).toFixed(0)}% · Provenance: ${sec.provenance ?? "inferred"}`
        );
      if (sec.gaps.length > 0) {
        const addressed = new Set(sec.addressed_gaps ?? []);
        doc
          .font("Helvetica-Bold")
          .fontSize(8)
          .fillColor("#555555")
          .text("Gaps: ", { continued: true })
          .font("Helvetica")
          .text(
            sec.gaps
              .map((g) => `${addressed.has(g) ? "[Addressed] " : "[Open] "}${g}`)
              .join("; ")
          );
      }
      doc.moveDown(0.2);
      for (const para of sec.content.split("\n")) {
        if (para.trim()) {
          doc
            .font("Helvetica")
            .fontSize(9)
            .fillColor("#1a1a1a")
            .text(para.trim().replace(/\*\*/g, ""));
        }
      }
      if (sec.reviewer_notes && sec.reviewer_notes.trim()) {
        doc.moveDown(0.2);
        doc
          .font("Helvetica-Bold")
          .fontSize(8.5)
          .fillColor(CD_MIDNIGHT)
          .text("Provider / Reviewer Narrative: ", { continued: true })
          .font("Helvetica")
          .fillColor("#1a1a1a")
          .text(sec.reviewer_notes.trim());
      }
      doc.moveDown(0.5);
    }

    // ---- OPTIONAL RISK REGISTER APPENDIX ----
    if (risks.length > 0) {
      doc.addPage();
      recordPage("AI Risk Register Appendix");
      doc.font("Helvetica-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("AI Risk Register Appendix");
      doc.moveDown(0.4);
      for (const r of risks) {
        doc
          .font("Helvetica-Bold")
          .fontSize(10)
          .fillColor(CD_GOLD)
          .text(`${r.risk_id} — ${r.title}`);
        doc
          .font("Helvetica")
          .fontSize(8.5)
          .fillColor("#1a1a1a")
          .text(
            `Severity: ${r.severity} (Score: ${r.inherent_score}, P${r.probability}×I${r.impact}) · ` +
              `Residual: ${r.residual_score ?? "unset"} · Status: ${r.status} · Owner: ${r.owner} · Review: ${r.review_date}`
          );
        if (r.mitigation?.trim()) {
          doc.text(`Mitigation: ${r.mitigation.trim()}`);
        }
        doc.moveDown(0.35);
      }
    }

    // ---- OVERSIGHT NOTES APPENDIX ----
    const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
    if (noteEntries.length > 0) {
      recordPage("Human Oversight Reviewer Notes");
      doc.moveDown(0.6);
      doc
        .font("Helvetica-Bold")
        .fontSize(13)
        .fillColor(CD_MIDNIGHT)
        .text("Human Oversight Reviewer Notes");
      doc.moveDown(0.3);
      for (const [evId, note] of noteEntries) {
        doc
          .font("Helvetica-Bold")
          .fontSize(8.5)
          .fillColor(CD_GOLD)
          .text(`${evId}: `, { continued: true })
          .font("Helvetica")
          .fillColor("#1a1a1a")
          .text(note.trim());
      }
    }

    // ---- DISCLAIMER ----
    doc.moveDown(0.8);
    recordPage("Disclaimer & Authenticity Notice");
    doc.moveTo(50, doc.y).lineTo(545, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
    doc.moveDown(0.5);
    doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Disclaimer & Authenticity Notice");
    doc.moveDown(0.2);
    doc
      .font("Helvetica")
      .fontSize(8.5)
      .fillColor("#1a1a1a")
      .text(
        "This technical file is generated by TECHFILE BUILDER (Cloud Dynasty) from runtime traces. " +
          "It provides a structured, audit-oriented starting point for EU AI Act Article 11 / Annex IV documentation. " +
          "It does not constitute a complete conformity assessment, legal advice, or a signed EU Declaration of Conformity. " +
          "SHA-256 digests and hash chains verify content integrity and do not prove legal authenticity without an external digital signature."
      );

    // ---- FILL TOC ----
    doc.switchToPage(tocPageIndex);
    let curY = tocBodyY;
    for (const entry of tocEntries) {
      doc.font("Helvetica").fontSize(10).fillColor(CD_MIDNIGHT).text(entry.label, 55, curY, {
        width: 420,
        lineBreak: false,
      });
      doc
        .font("Helvetica-Bold")
        .fontSize(10)
        .fillColor(CD_GOLD)
        .text(String(entry.page), 485, curY, { width: 55, align: "right", lineBreak: false });
      curY += 20;
    }

    stampPdfHeadersAndFooters(doc, `CLOUD DYNASTY · ${tf.system_name} (${tf.file_id})`, 1);
    doc.end();
  });
}
