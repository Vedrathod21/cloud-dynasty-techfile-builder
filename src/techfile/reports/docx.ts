/**
 * Editable DOCX technical file builder with Cloud Dynasty cover page,
 * headers/footers, page numbering, risk register table, and oversight notes.
 */

import {
  AlignmentType,
  BorderStyle,
  Document,
  Footer,
  Header,
  HeadingLevel,
  Packer,
  PageBreak,
  PageNumber,
  Paragraph,
  Table,
  TableCell,
  TableRow,
  TextRun,
  WidthType,
} from "docx";
import type { RiskItem, TechnicalFile } from "../models";
import { CD_BORDER, CD_GOLD, CD_MIDNIGHT, CD_PLATINUM, parseBoldRuns } from "./helpers";

export async function buildDocxBuffer(
  tf: TechnicalFile,
  risks: RiskItem[],
  oversightNotes: Record<string, string>
): Promise<Buffer> {
  const ep = tf.evidence_packet;
  const goldHex = CD_GOLD.replace("#", "");
  const midnightHex = CD_MIDNIGHT.replace("#", "");
  const platinumHex = CD_PLATINUM.replace("#", "");
  const borderHex = CD_BORDER.replace("#", "");

  const totalGaps = tf.sections.reduce((acc, s) => acc + s.gaps.length, 0);
  const addressedGaps = tf.sections.reduce((acc, s) => acc + (s.addressed_gaps?.length ?? 0), 0);

  const cellBorders = {
    top: { style: BorderStyle.SINGLE, size: 4, color: borderHex },
    bottom: { style: BorderStyle.SINGLE, size: 4, color: borderHex },
    left: { style: BorderStyle.SINGLE, size: 4, color: borderHex },
    right: { style: BorderStyle.SINGLE, size: 4, color: borderHex },
  };

  const coverChildren: Array<Paragraph | Table> = [
    new Paragraph({ spacing: { before: 1400 }, text: "" }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      children: [
        new TextRun({ text: "CLOUD DYNASTY", bold: true, size: 28, color: goldHex, font: "Calibri" }),
      ],
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { before: 180, after: 120 },
      children: [
        new TextRun({ text: "TECHFILE BUILDER", bold: true, size: 52, color: midnightHex, font: "Calibri" }),
      ],
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { after: 100 },
      children: [
        new TextRun({
          text: "EU AI Act Technical Documentation & Audit Evidence Packet",
          size: 24,
          color: midnightHex,
          font: "Calibri",
        }),
      ],
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { after: 800 },
      children: [
        new TextRun({
          text: "Beyond Boundaries. Beyond Time.",
          italics: true,
          size: 20,
          color: goldHex,
          font: "Calibri",
        }),
      ],
    }),
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      rows: [
        ["File ID", tf.file_id],
        ["AI System", tf.system_name],
        ["Version", tf.system_version],
        ["Provider", tf.provider],
        ["Intended Purpose", tf.intended_purpose],
        ["Generated (UTC)", tf.generated_at],
        ["Identifier Redaction", ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"],
        ["Annex IV Gaps Addressed", `${addressedGaps} / ${totalGaps}`],
        ["Manifest Root SHA-256", ep?.manifest_root_hash ?? "N/A"],
      ].map(
        ([k, v]) =>
          new TableRow({
            children: [
              new TableCell({
                width: { size: 32, type: WidthType.PERCENTAGE },
                borders: cellBorders,
                children: [
                  new Paragraph({
                    children: [new TextRun({ text: k, bold: true, size: 19, color: midnightHex, font: "Calibri" })],
                  }),
                ],
              }),
              new TableCell({
                width: { size: 68, type: WidthType.PERCENTAGE },
                borders: cellBorders,
                children: [
                  new Paragraph({
                    children: [new TextRun({ text: String(v), size: 18, font: "Calibri" })],
                  }),
                ],
              }),
            ],
          })
      ),
    }),
    new Paragraph({ children: [new PageBreak()] }),
  ];

  const bodyChildren: Array<Paragraph | Table> = [
    new Paragraph({
      heading: HeadingLevel.HEADING_1,
      children: [
        new TextRun({ text: "Contents", bold: true, size: 30, color: midnightHex, font: "Calibri" }),
      ],
    }),
    ...[
      "1. Executive Summary & Evidence Packet",
      "2. Annex IV Technical Documentation (Sections S1–S9)",
      ...(risks.length > 0 ? ["3. AI Risk Register Appendix"] : []),
      ...(Object.values(oversightNotes).some((v) => v?.trim())
        ? ["4. Human Oversight Reviewer Notes"]
        : []),
      "Disclaimer & Authenticity Notice",
    ].map(
      (line) =>
        new Paragraph({
          spacing: { after: 80 },
          children: [new TextRun({ text: line, size: 21, color: midnightHex, font: "Calibri" })],
        })
    ),
    new Paragraph({ text: "" }),
  ];

  if (ep) {
    const stats = ep.summary_stats as Record<string, unknown>;
    bodyChildren.push(
      new Paragraph({
        heading: HeadingLevel.HEADING_1,
        children: [
          new TextRun({
            text: "Executive Summary & Evidence Packet",
            bold: true,
            size: 28,
            color: midnightHex,
            font: "Calibri",
          }),
        ],
      }),
      new Paragraph({
        spacing: { after: 140 },
        children: [
          new TextRun({
            text:
              `Packet ID: ${ep.packet_id} · Events: ${String(stats.total_events ?? 0)} · ` +
              `Groups: ${ep.items.length} · Oversight actions: ${String(stats.oversight_actions ?? 0)} · ` +
              `Risk flags: ${String(stats.risk_flags ?? 0)}`,
            size: 20,
            font: "Calibri",
          }),
        ],
      })
    );

    for (const item of ep.items) {
      bodyChildren.push(
        new Paragraph({
          heading: HeadingLevel.HEADING_2,
          children: [new TextRun({ text: item.title, bold: true, size: 23, color: goldHex, font: "Calibri" })],
        }),
        new Paragraph({
          children: parseBoldRuns(
            `**ID:** ${item.item_id} · **Provenance:** ${item.provenance ?? "inferred"} · **Category:** ${item.category}`,
            midnightHex,
            19
          ),
        }),
        new Paragraph({
          children: parseBoldRuns(`**Articles:** ${item.articles.join(", ")}`, midnightHex, 19),
        }),
        new Paragraph({
          children: parseBoldRuns(`**Annex IV:** ${item.annex_sections.join(", ")}`, midnightHex, 19),
        }),
        new Paragraph({
          children: [new TextRun({ text: item.summary, size: 19, font: "Calibri" })],
        }),
        new Paragraph({
          spacing: { after: 120 },
          children: [
            new TextRun({
              text: `SHA-256: ${item.integrity_hash ?? ""}`,
              italics: true,
              size: 16,
              color: platinumHex,
              font: "Calibri",
            }),
          ],
        })
      );
    }
  }

  bodyChildren.push(
    new Paragraph({ children: [new PageBreak()] }),
    new Paragraph({
      heading: HeadingLevel.HEADING_1,
      children: [
        new TextRun({
          text: "Annex IV Technical Documentation",
          bold: true,
          size: 28,
          color: midnightHex,
          font: "Calibri",
        }),
      ],
    })
  );

  for (const sec of tf.sections) {
    bodyChildren.push(
      new Paragraph({
        heading: HeadingLevel.HEADING_2,
        children: [new TextRun({ text: sec.title, bold: true, size: 23, color: goldHex, font: "Calibri" })],
      }),
      new Paragraph({
        spacing: { after: 60 },
        children: [
          new TextRun({
            text: `Evidence-driven completeness: ${(sec.completeness * 100).toFixed(0)}% · Provenance: ${sec.provenance ?? "inferred"}`,
            italics: true,
            size: 18,
            color: platinumHex,
            font: "Calibri",
          }),
        ],
      })
    );

    if (sec.gaps.length > 0) {
      const addressed = new Set(sec.addressed_gaps ?? []);
      for (const g of sec.gaps) {
        bodyChildren.push(
          new Paragraph({
            bullet: { level: 0 },
            children: parseBoldRuns(
              `**[${addressed.has(g) ? "Addressed" : "Open"}]** ${g}`,
              midnightHex,
              19
            ),
          })
        );
      }
    }

    for (const line of sec.content.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (trimmed.startsWith("- ")) {
        bodyChildren.push(
          new Paragraph({
            bullet: { level: 0 },
            children: parseBoldRuns(trimmed.slice(2), undefined, 19),
          })
        );
      } else {
        bodyChildren.push(
          new Paragraph({
            spacing: { after: 60 },
            children: parseBoldRuns(trimmed, undefined, 19),
          })
        );
      }
    }

    if (sec.reviewer_notes && sec.reviewer_notes.trim()) {
      bodyChildren.push(
        new Paragraph({
          spacing: { before: 80, after: 120 },
          children: parseBoldRuns(`**Provider / Reviewer Narrative:** ${sec.reviewer_notes.trim()}`, midnightHex, 19),
        })
      );
    }
  }

  if (risks.length > 0) {
    bodyChildren.push(
      new Paragraph({ children: [new PageBreak()] }),
      new Paragraph({
        heading: HeadingLevel.HEADING_1,
        children: [
          new TextRun({ text: "AI Risk Register Appendix", bold: true, size: 28, color: midnightHex, font: "Calibri" }),
        ],
      }),
      new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        rows: [
          new TableRow({
            children: ["ID", "Risk", "Score", "Severity", "Residual", "Status", "Owner"].map(
              (h) =>
                new TableCell({
                  borders: cellBorders,
                  children: [
                    new Paragraph({
                      children: [new TextRun({ text: h, bold: true, size: 17, color: midnightHex, font: "Calibri" })],
                    }),
                  ],
                })
            ),
          }),
          ...risks.map(
            (r) =>
              new TableRow({
                children: [
                  r.risk_id,
                  r.title,
                  String(r.inherent_score),
                  r.severity,
                  r.residual_score !== null && r.residual_score !== undefined
                    ? String(r.residual_score)
                    : "unset",
                  r.status,
                  r.owner,
                ].map(
                  (val) =>
                    new TableCell({
                      borders: cellBorders,
                      children: [
                        new Paragraph({
                          children: [new TextRun({ text: val, size: 16, font: "Calibri" })],
                        }),
                      ],
                    })
                ),
              })
          ),
        ],
      })
    );
  }

  const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
  if (noteEntries.length > 0) {
    bodyChildren.push(
      new Paragraph({
        heading: HeadingLevel.HEADING_1,
        children: [
          new TextRun({ text: "Human Oversight Reviewer Notes", bold: true, size: 28, color: midnightHex, font: "Calibri" }),
        ],
      }),
      ...noteEntries.map(
        ([evId, note]) =>
          new Paragraph({
            bullet: { level: 0 },
            children: parseBoldRuns(`**${evId}:** ${note.trim()}`, midnightHex, 19),
          })
      )
    );
  }

  bodyChildren.push(
    new Paragraph({
      heading: HeadingLevel.HEADING_1,
      children: [new TextRun({ text: "Disclaimer", bold: true, size: 28, color: midnightHex, font: "Calibri" })],
    }),
    new Paragraph({
      children: [
        new TextRun({
          text:
            "This technical file is generated by TECHFILE BUILDER (Cloud Dynasty) from runtime traces. " +
            "It provides a structured, audit-oriented starting point for EU AI Act Article 11 / Annex IV documentation. " +
            "It does not constitute a complete conformity assessment, legal advice, or a signed EU Declaration of Conformity. " +
            "SHA-256 hashes verify content integrity and do not establish legal authenticity without an external digital signature.",
          size: 19,
          font: "Calibri",
        }),
      ],
    })
  );

  const doc = new Document({
    title: `Technical File — ${tf.system_name}`,
    creator: "Cloud Dynasty TECHFILE BUILDER",
    description: `EU AI Act Technical File (${tf.file_id})`,
    sections: [
      {
        properties: {},
        children: coverChildren,
      },
      {
        headers: {
          default: new Header({
            children: [
              new Paragraph({
                alignment: AlignmentType.RIGHT,
                children: [
                  new TextRun({
                    text: `CLOUD DYNASTY · ${tf.system_name} (${tf.file_id})`,
                    size: 15,
                    color: platinumHex,
                    font: "Calibri",
                  }),
                ],
              }),
            ],
          }),
        },
        footers: {
          default: new Footer({
            children: [
              new Paragraph({
                alignment: AlignmentType.CENTER,
                children: [
                  new TextRun({ text: "Page ", size: 15, color: platinumHex, font: "Calibri" }),
                  new TextRun({
                    children: [PageNumber.CURRENT],
                    size: 15,
                    color: platinumHex,
                    font: "Calibri",
                  }),
                  new TextRun({ text: " of ", size: 15, color: platinumHex, font: "Calibri" }),
                  new TextRun({
                    children: [PageNumber.TOTAL_PAGES],
                    size: 15,
                    color: platinumHex,
                    font: "Calibri",
                  }),
                ],
              }),
            ],
          }),
        },
        children: bodyChildren,
      },
    ],
  });

  return Packer.toBuffer(doc);
}
