/**
 * Standalone PDF report presets:
 * - Risk Assessment PDF (Article 9 focus): executive summary, severity breakdown,
 *   5x5 matrix grid summary, full risk register details & mitigation tracking.
 * - Audit Trail PDF (Article 12/14 focus): packet manifest, SHA-256 hash chain entries,
 *   human oversight decision log, and evidence traceability summary.
 */

import PDFDocument from "pdfkit";
import type { RiskItem, TechnicalFile } from "../models";
import { CD_BLUE, CD_GOLD, CD_MIDNIGHT, CD_PLATINUM, stampPdfHeadersAndFooters } from "./helpers";

function createPdfShell(title: string, subject: string): {
  doc: PDFKit.PDFDocument;
  done: Promise<Buffer>;
} {
  const doc = new PDFDocument({
    size: "A4",
    bufferPages: true,
    margins: { top: 52, bottom: 52, left: 50, right: 50 },
    info: {
      Title: title,
      Author: "Cloud Dynasty TECHFILE BUILDER",
      Subject: subject,
    },
  });
  const chunks: Buffer[] = [];
  const done = new Promise<Buffer>((resolve, reject) => {
    doc.on("data", (c: Buffer) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
  });
  return { doc, done };
}

function renderPresetHeader(
  doc: PDFKit.PDFDocument,
  kicker: string,
  title: string,
  subtitle: string
): void {
  doc.rect(0, 0, doc.page.width, 10).fill(CD_GOLD);
  doc.font("Helvetica-Bold").fontSize(8.5).fillColor(CD_GOLD).text(kicker, { characterSpacing: 1.5 });
  doc.moveDown(0.3);
  doc.font("Helvetica-Bold").fontSize(20).fillColor(CD_MIDNIGHT).text(title);
  doc.moveDown(0.2);
  doc.font("Helvetica").fontSize(9.5).fillColor(CD_BLUE).text(subtitle);
  doc.moveDown(0.5);
  doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.75).strokeColor(CD_GOLD).stroke();
  doc.moveDown(0.8);
}

export async function buildRiskAssessmentPdfBuffer(
  tf: TechnicalFile,
  risks: RiskItem[]
): Promise<Buffer> {
  const { doc, done } = createPdfShell(
    `Risk Assessment — ${tf.system_name}`,
    `EU AI Act Article 9 Risk Register (${tf.file_id})`
  );

  renderPresetHeader(
    doc,
    "CLOUD DYNASTY · EU AI ACT ARTICLE 9",
    "Standalone Risk Assessment Report",
    `${tf.system_name} v${tf.system_version} · File ID: ${tf.file_id} · Generated: ${tf.generated_at}`
  );

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  let residualSet = 0;
  for (const r of risks) {
    bySeverity[r.severity] += 1;
    if (r.residual_score !== null && r.residual_score !== undefined) residualSet += 1;
  }

  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Executive Summary");
  doc.moveDown(0.25);
  doc
    .font("Helvetica")
    .fontSize(9.5)
    .fillColor("#1a1a1a")
    .text(
      `Provider: ${tf.provider}\n` +
        `Intended Purpose: ${tf.intended_purpose.slice(0, 220)}\n` +
        `Total Identified Risks: ${risks.length} · Critical: ${bySeverity.critical} · High: ${bySeverity.high} · ` +
        `Medium: ${bySeverity.medium} · Low: ${bySeverity.low}\n` +
        `Human Residual Assessments Completed: ${residualSet} / ${risks.length}`
    );
  doc.moveDown(0.8);

  // Compact 5x5 matrix grid summary
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("5×5 Inherent Risk Matrix Distribution");
  doc.moveDown(0.3);
  const cellW = 46;
  const cellH = 22;
  const originX = 95;
  const originY = doc.y;
  const counts = new Map<string, number>();
  for (const r of risks) {
    const key = `${r.probability}-${r.impact}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  for (let rowIdx = 0; rowIdx < 5; rowIdx += 1) {
    const prob = 5 - rowIdx;
    const y = originY + rowIdx * cellH;
    doc.font("Helvetica-Bold").fontSize(7.5).fillColor("#555555").text(`P${prob}`, originX - 24, y + 7, { width: 20, align: "right" });
    for (let colIdx = 0; colIdx < 5; colIdx += 1) {
      const imp = colIdx + 1;
      const x = originX + colIdx * cellW;
      const score = prob * imp;
      const count = counts.get(`${prob}-${imp}`) ?? 0;
      const fill =
        score >= 16 ? "#f6d7d7" : score >= 10 ? "#faebc9" : score >= 5 ? "#dce8f5" : "#f2f4f7";
      doc.rect(x, y, cellW - 2, cellH - 2).fillAndStroke(fill, "#cbd5e1");
      doc
        .font(count > 0 ? "Helvetica-Bold" : "Helvetica")
        .fontSize(7.5)
        .fillColor("#111827")
        .text(count > 0 ? `${score} (${count})` : String(score), x, y + 6, {
          width: cellW - 2,
          align: "center",
          lineBreak: false,
        });
    }
  }
  doc.y = originY + 5 * cellH + 14;
  doc.font("Helvetica").fontSize(7.5).fillColor("#555555").text("Columns: Impact I1 (minor) → I5 (severe). Parentheses show number of risks in cell.");
  doc.moveDown(0.9);

  // Detailed register entries
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Risk Register Detail");
  doc.moveDown(0.35);

  if (risks.length === 0) {
    doc.font("Helvetica").fontSize(9).fillColor("#555555").text("No risks seeded or manually logged for this technical file.");
  } else {
    for (const r of risks) {
      doc.font("Helvetica-Bold").fontSize(10).fillColor(CD_GOLD).text(`${r.risk_id} — ${r.title}`);
      doc
        .font("Helvetica")
        .fontSize(8.5)
        .fillColor("#1a1a1a")
        .text(
          `Category: ${r.category} · Provenance: ${r.provenance} · Status: ${r.status} · Owner: ${r.owner} · Review: ${r.review_date}`
        )
        .text(
          `Inherent: P${r.probability} × I${r.impact} = ${r.inherent_score} (${r.severity.toUpperCase()}) · ` +
            `Residual: ${
              r.residual_score !== null && r.residual_score !== undefined
                ? `P${r.residual_probability ?? "?"} × I${r.residual_impact ?? "?"} = ${r.residual_score}`
                : "unset (requires human assessment)"
            }`
        );
      if (r.mitigation?.trim()) {
        doc.text(`Mitigation: ${r.mitigation.trim()}`);
      }
      if (r.rationale?.trim()) {
        doc.font("Helvetica-Oblique").fontSize(8).fillColor("#444444").text(`Rationale: ${r.rationale.trim()}`);
      }
      doc.moveDown(0.45);
    }
  }

  doc.moveDown(0.5);
  doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
  doc.moveDown(0.4);
  doc
    .font("Helvetica")
    .fontSize(7.5)
    .fillColor("#555555")
    .text(
      "Note: Automated risk items are seeded strictly from observed runtime trace signals. Residual risk scoring and " +
        "acceptability decisions require human governance approval and do not constitute legal certification."
    );

  stampPdfHeadersAndFooters(doc, `CLOUD DYNASTY · Risk Assessment · ${tf.system_name} (${tf.file_id})`, 0);
  doc.end();
  return done;
}

export async function buildAuditTrailPdfBuffer(
  tf: TechnicalFile,
  oversightNotes: Record<string, string>
): Promise<Buffer> {
  const { doc, done } = createPdfShell(
    `Audit Trail — ${tf.system_name}`,
    `EU AI Act Article 12/14 Audit Trail & Hash Chain (${tf.file_id})`
  );
  const ep = tf.evidence_packet;

  renderPresetHeader(
    doc,
    "CLOUD DYNASTY · EU AI ACT ARTICLES 12 & 14",
    "Standalone Audit Trail & Integrity Report",
    `${tf.system_name} v${tf.system_version} · File ID: ${tf.file_id} · Generated: ${tf.generated_at}`
  );

  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Evidence Packet Manifest");
  doc.moveDown(0.25);
  doc
    .font("Helvetica")
    .fontSize(9)
    .fillColor("#1a1a1a")
    .text(
      `Packet ID: ${ep?.packet_id ?? "N/A"}\n` +
        `Period: ${ep?.period_start ?? "N/A"} → ${ep?.period_end ?? "N/A"}\n` +
        `Identifier Redaction: ${ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"}\n` +
        `Evidence Items: ${ep?.items.length ?? 0} · Hash Chain Entries: ${ep?.hash_chain?.length ?? 0}\n` +
        `Manifest Root SHA-256: ${ep?.manifest_root_hash ?? "N/A"}`
    );
  doc.moveDown(0.8);

  // Oversight decision log
  const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Human Oversight & Reviewer Decision Log");
  doc.moveDown(0.25);
  if (noteEntries.length === 0) {
    doc
      .font("Helvetica")
      .fontSize(8.5)
      .fillColor("#555555")
      .text("No human oversight decisions or reviewer notes were attached to this export.");
  } else {
    for (const [evId, note] of noteEntries) {
      doc
        .font("Helvetica-Bold")
        .fontSize(8.5)
        .fillColor(CD_GOLD)
        .text(`${evId}: `, { continued: true })
        .font("Helvetica")
        .fillColor("#1a1a1a")
        .text(note.trim());
      doc.moveDown(0.15);
    }
  }
  doc.moveDown(0.8);

  // Hash chain entries
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("SHA-256 Evidence Hash Chain");
  doc.moveDown(0.25);
  const chain = ep?.hash_chain ?? [];
  if (chain.length === 0) {
    doc.font("Helvetica").fontSize(8.5).fillColor("#555555").text("No hash-chain records present in this evidence packet.");
  } else {
    for (const link of chain) {
      doc
        .font("Helvetica-Bold")
        .fontSize(8.5)
        .fillColor(CD_GOLD)
        .text(`#${link.index} · ${link.item_id}`)
        .font("Courier")
        .fontSize(7)
        .fillColor("#1f2937")
        .text(`prev: ${link.previous_hash}`)
        .text(`item: ${link.content_hash}`)
        .text(`link: ${link.chain_hash}`);
      doc.moveDown(0.25);
    }
  }

  doc.moveDown(0.4);
  doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
  doc.moveDown(0.4);
  doc
    .font("Helvetica")
    .fontSize(7.5)
    .fillColor("#555555")
    .text(
      "Integrity vs. Authenticity Notice: SHA-256 hash chains verify that recorded packet contents have not changed " +
        "since generation. Issuer authenticity requires verifying a detached Ed25519 signature envelope created with a " +
        "persistent organizational key (or external KMS/HSM in production)."
    );

  stampPdfHeadersAndFooters(doc, `CLOUD DYNASTY · Audit Trail · ${tf.system_name} (${tf.file_id})`, 0);
  doc.end();
  return done;
}
