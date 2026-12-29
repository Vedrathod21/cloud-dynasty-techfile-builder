/**
 * Archival PDF/A-2b metadata-profile export builder.
 *
 * Embeds a structured XMP metadata stream declaring pdfaid:part=2, pdfaid:conformance=B,
 * Dublin Core title/creator/date/description, and full Cloud Dynasty technical file
 * contents with zero transparency layers.
 *
 * Honesty note: This produces a PDF/A-2b metadata-profile archival artifact; formal
 * ISO 19005-2 conformance certification requires external verification (e.g., veraPDF)
 * with embedded ICC color profile and subsetted TrueType/OpenType fonts.
 */

import PDFDocument from "pdfkit";
import type { RiskItem, TechnicalFile } from "../models";
import { CD_BLUE, CD_GOLD, CD_MIDNIGHT, CD_PLATINUM, stampPdfHeadersAndFooters } from "./helpers";

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function buildPdfAXmpPacket(tf: TechnicalFile): string {
  const title = escapeXml(`Technical File — ${tf.system_name} (${tf.file_id})`);
  const desc = escapeXml(
    `EU AI Act Annex IV archival technical file metadata-profile export. Manifest root SHA-256: ${
      tf.evidence_packet?.manifest_root_hash ?? "N/A"
    }`
  );
  const created = escapeXml(tf.generated_at);
  return [
    '<?xpacket begin="\uFEFF" id="W5M0MpCehiHzreSzNTczkc9d"?>',
    '<x:xmpmeta xmlns:x="adobe:ns:meta/">',
    '  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
    '    <rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/">',
    "      <pdfaid:part>2</pdfaid:part>",
    "      <pdfaid:conformance>B</pdfaid:conformance>",
    "    </rdf:Description>",
    '    <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">',
    `      <dc:title><rdf:Alt><rdf:li xml:lang="x-default">${title}</rdf:li></rdf:Alt></dc:title>`,
    `      <dc:description><rdf:Alt><rdf:li xml:lang="x-default">${desc}</rdf:li></rdf:Alt></dc:description>`,
    "      <dc:creator><rdf:Seq><rdf:li>Cloud Dynasty TECHFILE BUILDER</rdf:li></rdf:Seq></dc:creator>",
    "    </rdf:Description>",
    '    <rdf:Description rdf:about="" xmlns:xmp="http://ns.adobe.com/xap/1.0/">',
    `      <xmp:CreateDate>${created}</xmp:CreateDate>`,
    "      <xmp:CreatorTool>Cloud Dynasty TECHFILE BUILDER v2.1.0</xmp:CreatorTool>",
    "    </rdf:Description>",
    "  </rdf:RDF>",
    "</x:xmpmeta>",
    '<?xpacket end="w"?>',
  ].join("\n");
}

export async function buildPdfABuffer(
  tf: TechnicalFile,
  risks: RiskItem[],
  oversightNotes: Record<string, string>
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const ep = tf.evidence_packet;
    const doc = new PDFDocument({
      size: "A4",
      pdfVersion: "1.7",
      bufferPages: true,
      margins: { top: 54, bottom: 54, left: 50, right: 50 },
      info: {
        Title: `Technical File (Archival PDF/A-2b Profile) — ${tf.system_name}`,
        Author: "Cloud Dynasty TECHFILE BUILDER",
        Subject: `EU AI Act Annex IV Archival Export (${tf.file_id})`,
        Keywords: "EU AI Act, Annex IV, PDF/A-2b profile, Cloud Dynasty, Technical File",
        Creator: "Cloud Dynasty TECHFILE BUILDER v2.1.0",
        Producer: "PDFKit (Archival Metadata Profile)",
      },
    });

    const chunks: Buffer[] = [];
    doc.on("data", (c: Buffer) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    // Attach uncompressed XMP pdfaid metadata stream to PDF catalog (PDF/A requirement)
    const xmpBytes = Buffer.from(buildPdfAXmpPacket(tf), "utf-8");
    const metaRef = doc.ref({
      Type: "Metadata",
      Subtype: "XML",
      Length: xmpBytes.length,
    });
    (metaRef as unknown as { compress: boolean }).compress = false;
    metaRef.end(xmpBytes);
    (doc as unknown as { _root: { data: Record<string, unknown> } })._root.data.Metadata = metaRef;

    // Cover page (opaque solid fills, zero transparency)
    doc.rect(0, 0, doc.page.width, 12).fill(CD_GOLD);
    doc.moveDown(3);
    doc.font("Helvetica-Bold").fontSize(9).fillColor(CD_GOLD).text("CLOUD DYNASTY · ARCHIVAL RECORD", {
      align: "center",
      characterSpacing: 2,
    });
    doc.moveDown(0.5);
    doc.font("Helvetica-Bold").fontSize(24).fillColor(CD_MIDNIGHT).text("TECHFILE BUILDER", { align: "center" });
    doc.moveDown(0.25);
    doc
      .font("Helvetica")
      .fontSize(11)
      .fillColor(CD_BLUE)
      .text("EU AI Act Annex IV Technical File — Archival PDF/A-2b Profile", { align: "center" });
    doc.moveDown(1.5);
    doc.moveTo(75, doc.y).lineTo(doc.page.width - 75, doc.y).lineWidth(0.75).strokeColor(CD_GOLD).stroke();
    doc.moveDown(1.2);

    const metaRows: Array<[string, string]> = [
      ["File ID", tf.file_id],
      ["AI System", `${tf.system_name} v${tf.system_version}`],
      ["Provider", tf.provider],
      ["Generated (UTC)", tf.generated_at],
      ["Archival Profile", "PDF/A-2b XMP Metadata Profile (pdfaid:part=2, conformance=B)"],
      ["Identifier Redaction", ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"],
      ["Manifest Root SHA-256", ep?.manifest_root_hash ?? "N/A"],
    ];
    for (const [k, v] of metaRows) {
      doc
        .font("Helvetica-Bold")
        .fontSize(9)
        .fillColor(CD_GOLD)
        .text(`${k}: `, 60, doc.y, { continued: true, width: doc.page.width - 120 })
        .font("Helvetica")
        .fillColor("#111827")
        .text(v);
      doc.moveDown(0.35);
    }

    doc.moveDown(1.5);
    doc
      .font("Helvetica-Oblique")
      .fontSize(8)
      .fillColor("#4b5563")
      .text(
        "Archival Profile Notice: This PDF embeds an XMP PDF/A-2b identification packet and Dublin Core metadata. " +
          "Formal ISO 19005-2 certification requires external validation (e.g., veraPDF) with an organization-supplied ICC color profile and subsetted embedded fonts.",
        60,
        doc.y,
        { width: doc.page.width - 120 }
      );

    // Sections page
    doc.addPage();
    doc.font("Helvetica-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Annex IV Technical Documentation");
    doc.moveDown(0.4);
    for (const sec of tf.sections) {
      doc.font("Helvetica-Bold").fontSize(10.5).fillColor(CD_GOLD).text(sec.title);
      doc
        .font("Helvetica")
        .fontSize(8)
        .fillColor("#4b5563")
        .text(`Completeness: ${(sec.completeness * 100).toFixed(0)}% · Provenance: ${sec.provenance ?? "inferred"}`);
      doc.moveDown(0.15);
      for (const line of sec.content.split("\n")) {
        if (line.trim()) {
          doc.font("Helvetica").fontSize(8.5).fillColor("#111827").text(line.trim().replace(/\*\*/g, ""));
        }
      }
      if (sec.reviewer_notes?.trim()) {
        doc
          .font("Helvetica-Bold")
          .fontSize(8)
          .fillColor(CD_MIDNIGHT)
          .text("Reviewer Narrative: ", { continued: true })
          .font("Helvetica")
          .text(sec.reviewer_notes.trim());
      }
      doc.moveDown(0.45);
    }

    if (risks.length > 0) {
      doc.addPage();
      doc.font("Helvetica-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Risk Register Snapshot");
      doc.moveDown(0.35);
      for (const r of risks) {
        doc
          .font("Helvetica-Bold")
          .fontSize(9.5)
          .fillColor(CD_GOLD)
          .text(`${r.risk_id} — ${r.title}`);
        doc
          .font("Helvetica")
          .fontSize(8)
          .fillColor("#111827")
          .text(
            `P${r.probability}×I${r.impact} = ${r.inherent_score} (${r.severity}) · Residual: ${
              r.residual_score ?? "unset"
            } · Status: ${r.status} · Owner: ${r.owner}`
          );
        doc.moveDown(0.25);
      }
    }

    const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
    if (noteEntries.length > 0) {
      doc.moveDown(0.6);
      doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Oversight Log");
      doc.moveDown(0.2);
      for (const [evId, note] of noteEntries) {
        doc
          .font("Helvetica-Bold")
          .fontSize(8)
          .fillColor(CD_GOLD)
          .text(`${evId}: `, { continued: true })
          .font("Helvetica")
          .fillColor("#111827")
          .text(note.trim());
      }
    }

    doc.moveDown(0.6);
    doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
    doc.moveDown(0.3);
    doc
      .font("Helvetica")
      .fontSize(7.5)
      .fillColor("#4b5563")
      .text(
        "Generated by Cloud Dynasty TECHFILE BUILDER. Not legal advice or a signed EU Declaration of Conformity."
      );

    stampPdfHeadersAndFooters(doc, `CLOUD DYNASTY · Archival PDF/A-2b Profile · ${tf.file_id}`, 1);
    doc.end();
  });
}
