/**
 * Strict ISO 19005-2 Archival PDF/A-2b export builder.
 *
 * Standards implemented:
 * - PDFKit native `subset: "PDF/A-2b"` on PDF 1.7
 * - Embedded sRGB IEC61966-2.1 ICC color profile & `/OutputIntents` (`GTS_PDFA1`)
 * - Uncompressed XMP metadata packet with `<pdfaid:part>2</pdfaid:part>`,
 *   `<pdfaid:conformance>B</pdfaid:conformance>`, Dublin Core, and synchronized Info dates
 * - 100% embedded subsetted TrueType fonts (zero unembedded Standard 14 Helvetica/Times/Courier)
 * - Zero transparency/alpha layers (`/SMask`, `/CA < 1`)
 * - Trailer `/ID` array automatically emitted
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import PDFDocument from "pdfkit";
import type { RiskItem, TechnicalFile } from "../models";
import { CD_BLUE, CD_GOLD, CD_MIDNIGHT, CD_PLATINUM, stampPdfHeadersAndFooters } from "./helpers";

export interface PdfAEmbeddedFonts {
  regularPath: string;
  boldPath: string;
  italicPath: string;
}

export interface PdfAComplianceInspection {
  compliant: boolean;
  pdf_version_1_7: boolean;
  xmp_pdfaid_part_2: boolean;
  xmp_pdfaid_conformance_b: boolean;
  has_output_intent: boolean;
  has_gts_pdfa1: boolean;
  has_srgb_icc_name: boolean;
  has_embedded_truetype_fonts: boolean;
  no_unembedded_standard14_fonts: boolean;
  no_transparency_smask: boolean;
  has_trailer_id: boolean;
}

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));

function bundledFontCandidates(filename: string): string[] {
  return [
    path.resolve(process.cwd(), "assets/fonts", filename),
    path.resolve(MODULE_DIR, "../../../assets/fonts", filename),
    path.resolve(MODULE_DIR, "../../assets/fonts", filename),
    path.resolve(MODULE_DIR, "../assets/fonts", filename),
    path.resolve(MODULE_DIR, "assets/fonts", filename),
  ];
}

const FONT_REGULAR_CANDIDATES = [
  ...bundledFontCandidates("DejaVuSans.ttf"),
  "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
  "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
  "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
  "/System/Library/Fonts/Supplemental/Arial.ttf",
  "C:\\Windows\\Fonts\\arial.ttf",
];

const FONT_BOLD_CANDIDATES = [
  ...bundledFontCandidates("DejaVuSans-Bold.ttf"),
  "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
  "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
  "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
  "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
  "C:\\Windows\\Fonts\\arialbd.ttf",
];

const FONT_ITALIC_CANDIDATES = [
  ...bundledFontCandidates("DejaVuSans.ttf"),
  "/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf",
  "/usr/share/fonts/liberation/LiberationSans-Italic.ttf",
  "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
  "/System/Library/Fonts/Supplemental/Arial Italic.ttf",
  "C:\\Windows\\Fonts\\ariali.ttf",
];

function firstExistingPath(candidates: Array<string | undefined>): string | null {
  for (const p of candidates) {
    if (p && p.trim() && fs.existsSync(p.trim())) {
      return p.trim();
    }
  }
  return null;
}

export function resolvePdfAEmbeddedFonts(): PdfAEmbeddedFonts {
  const regularPath = firstExistingPath([
    process.env.TECHFILE_PDFA_FONT_REGULAR,
    ...FONT_REGULAR_CANDIDATES,
  ]);
  if (!regularPath) {
    throw new Error(
      "Strict ISO PDF/A-2b requires an embedded TrueType font (.ttf), but no regular TrueType font was found. Set TECHFILE_PDFA_FONT_REGULAR."
    );
  }
  const boldPath =
    firstExistingPath([process.env.TECHFILE_PDFA_FONT_BOLD, ...FONT_BOLD_CANDIDATES]) ??
    regularPath;
  const italicPath =
    firstExistingPath([process.env.TECHFILE_PDFA_FONT_ITALIC, ...FONT_ITALIC_CANDIDATES]) ??
    regularPath;

  return { regularPath, boldPath, italicPath };
}

/**
 * Inspects generated PDF bytes for strict ISO 19005-2 PDF/A-2b structural invariants.
 */
export function inspectPdfACompliance(pdfBuffer: Buffer): PdfAComplianceInspection {
  const raw = pdfBuffer.toString("latin1");
  const pdf_version_1_7 = raw.startsWith("%PDF-1.7");
  const xmp_pdfaid_part_2 = raw.includes("<pdfaid:part>2</pdfaid:part>");
  const xmp_pdfaid_conformance_b = raw.includes("<pdfaid:conformance>B</pdfaid:conformance>");
  const has_output_intent = raw.includes("/Type /OutputIntent") || raw.includes("/OutputIntent");
  const has_gts_pdfa1 = raw.includes("/GTS_PDFA1");
  const has_srgb_icc_name = raw.includes("sRGB IEC61966-2.1");
  const has_embedded_truetype_fonts = raw.includes("/FontFile2");
  const no_unembedded_standard14_fonts = !/\/BaseFont\s+\/(Helvetica|Times-Roman|Courier)\b/.test(raw);
  const no_transparency_smask = !raw.includes("/SMask");
  const has_trailer_id = raw.includes("/ID [");

  const compliant =
    pdf_version_1_7 &&
    xmp_pdfaid_part_2 &&
    xmp_pdfaid_conformance_b &&
    has_output_intent &&
    has_gts_pdfa1 &&
    has_srgb_icc_name &&
    has_embedded_truetype_fonts &&
    no_unembedded_standard14_fonts &&
    no_transparency_smask &&
    has_trailer_id;

  return {
    compliant,
    pdf_version_1_7,
    xmp_pdfaid_part_2,
    xmp_pdfaid_conformance_b,
    has_output_intent,
    has_gts_pdfa1,
    has_srgb_icc_name,
    has_embedded_truetype_fonts,
    no_unembedded_standard14_fonts,
    no_transparency_smask,
    has_trailer_id,
  };
}

export async function buildPdfABuffer(
  tf: TechnicalFile,
  risks: RiskItem[],
  oversightNotes: Record<string, string>
): Promise<Buffer> {
  const fonts = resolvePdfAEmbeddedFonts();
  const parsedDate = tf.generated_at ? new Date(tf.generated_at) : new Date();
  const docDate = Number.isNaN(parsedDate.getTime()) ? new Date() : parsedDate;

  return new Promise((resolve, reject) => {
    const ep = tf.evidence_packet;
    const options = {
      size: "A4",
      pdfVersion: "1.7",
      subset: "PDF/A-2b",
      bufferPages: true,
      margins: { top: 54, bottom: 54, left: 50, right: 50 },
      info: {
        Title: `Technical File (ISO 19005-2 PDF/A-2b) — ${tf.system_name}`,
        Author: "Cloud Dynasty TECHFILE BUILDER",
        Subject: `EU AI Act Annex IV Archival Export (${tf.file_id}) · Manifest Root SHA-256: ${
          ep?.manifest_root_hash ?? "N/A"
        }`,
        Keywords: "EU AI Act, Annex IV, PDF/A-2b, ISO 19005-2, Cloud Dynasty, Technical File",
        Creator: "Cloud Dynasty TECHFILE BUILDER v2.1.0",
        Producer: "PDFKit 0.21 (ISO 19005-2 PDF/A-2b + Embedded sRGB ICC)",
        CreationDate: docDate,
        ModDate: docDate,
      },
    } as PDFKit.PDFDocumentOptions & { subset: string };

    const doc = new PDFDocument(options);
    doc.registerFont("PDFA-Regular", fonts.regularPath);
    doc.registerFont("PDFA-Bold", fonts.boldPath);
    doc.registerFont("PDFA-Italic", fonts.italicPath);
    doc.font("PDFA-Regular");

    const chunks: Buffer[] = [];
    doc.on("data", (c: Buffer) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    // Cover page (strictly opaque solid fills, embedded TTF fonts only)
    doc.rect(0, 0, doc.page.width, 12).fill(CD_GOLD);
    doc.moveDown(3);
    doc.font("PDFA-Bold").fontSize(9).fillColor(CD_GOLD).text("CLOUD DYNASTY · ARCHIVAL RECORD", {
      align: "center",
      characterSpacing: 2,
    });
    doc.moveDown(0.5);
    doc.font("PDFA-Bold").fontSize(24).fillColor(CD_MIDNIGHT).text("TECHFILE BUILDER", { align: "center" });
    doc.moveDown(0.25);
    doc
      .font("PDFA-Regular")
      .fontSize(11)
      .fillColor(CD_BLUE)
      .text("EU AI Act Annex IV Technical File — ISO 19005-2 PDF/A-2b", { align: "center" });
    doc.moveDown(1.5);
    doc.moveTo(75, doc.y).lineTo(doc.page.width - 75, doc.y).lineWidth(0.75).strokeColor(CD_GOLD).stroke();
    doc.moveDown(1.2);

    const metaRows: Array<[string, string]> = [
      ["File ID", tf.file_id],
      ["AI System", `${tf.system_name} v${tf.system_version}`],
      ["Provider", tf.provider],
      ["Generated (UTC)", tf.generated_at],
      ["Archival Standard", "ISO 19005-2 PDF/A-2b (Embedded sRGB ICC + Subsetted TrueType Fonts)"],
      ["Identifier Redaction", ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"],
      ["Manifest Root SHA-256", ep?.manifest_root_hash ?? "N/A"],
    ];
    for (const [k, v] of metaRows) {
      doc
        .font("PDFA-Bold")
        .fontSize(9)
        .fillColor(CD_GOLD)
        .text(`${k}: `, 60, doc.y, { continued: true, width: doc.page.width - 120 })
        .font("PDFA-Regular")
        .fillColor("#111827")
        .text(v);
      doc.moveDown(0.35);
    }

    doc.moveDown(1.5);
    doc
      .font("PDFA-Italic")
      .fontSize(8)
      .fillColor("#4b5563")
      .text(
        "Archival Conformance Scope: This artifact embeds an sRGB IEC61966-2.1 ICC OutputIntent (GTS_PDFA1), " +
          "uncompressed XMP PDF/A-2b identification metadata, trailer file ID, opaque color operations, and subsetted TrueType font programs.",
        60,
        doc.y,
        { width: doc.page.width - 120 }
      );

    // Sections page
    doc.addPage();
    doc.font("PDFA-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Annex IV Technical Documentation");
    doc.moveDown(0.4);
    for (const sec of tf.sections) {
      doc.font("PDFA-Bold").fontSize(10.5).fillColor(CD_GOLD).text(sec.title);
      doc
        .font("PDFA-Regular")
        .fontSize(8)
        .fillColor("#4b5563")
        .text(`Completeness: ${(sec.completeness * 100).toFixed(0)}% · Provenance: ${sec.provenance ?? "inferred"}`);
      doc.moveDown(0.15);
      for (const line of sec.content.split("\n")) {
        if (line.trim()) {
          doc.font("PDFA-Regular").fontSize(8.5).fillColor("#111827").text(line.trim().replace(/\*\*/g, ""));
        }
      }
      if (sec.reviewer_notes?.trim()) {
        doc
          .font("PDFA-Bold")
          .fontSize(8)
          .fillColor(CD_MIDNIGHT)
          .text("Reviewer Narrative: ", { continued: true })
          .font("PDFA-Regular")
          .text(sec.reviewer_notes.trim());
      }
      doc.moveDown(0.45);
    }

    if (risks.length > 0) {
      doc.addPage();
      doc.font("PDFA-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Risk Register Snapshot");
      doc.moveDown(0.35);
      for (const r of risks) {
        doc
          .font("PDFA-Bold")
          .fontSize(9.5)
          .fillColor(CD_GOLD)
          .text(`${r.risk_id} — ${r.title}`);
        doc
          .font("PDFA-Regular")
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
      doc.font("PDFA-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Oversight Log");
      doc.moveDown(0.2);
      for (const [evId, note] of noteEntries) {
        doc
          .font("PDFA-Bold")
          .fontSize(8)
          .fillColor(CD_GOLD)
          .text(`${evId}: `, { continued: true })
          .font("PDFA-Regular")
          .fillColor("#111827")
          .text(note.trim());
      }
    }

    doc.moveDown(0.6);
    doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
    doc.moveDown(0.3);
    doc
      .font("PDFA-Regular")
      .fontSize(7.5)
      .fillColor("#4b5563")
      .text(
        "Generated by Cloud Dynasty TECHFILE BUILDER. Not legal advice or a signed EU Declaration of Conformity."
      );

    stampPdfHeadersAndFooters(
      doc,
      `CLOUD DYNASTY · ISO PDF/A-2b · ${tf.file_id}`,
      1,
      "PDFA-Regular"
    );
    doc.end();
  });
}
