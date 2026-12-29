import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import JSZip from "jszip";

import { TraceParser } from "../src/techfile/parser";
import { AIActMapper } from "../src/techfile/mapper";
import { TechnicalFileGenerator } from "../src/techfile/generator";
import { ReportBuilder, escapeCsvCell } from "../src/techfile/report";
import {
  canonicalJson,
  computeEvidenceItemHash,
  verifyEvidencePacket,
} from "../src/techfile/integrity";
import { evaluateAllFrameworks } from "../src/techfile/frameworks/index";
import { buildInitialRiskRegister } from "../src/techfile/risk";
import { buildAnalytics } from "../src/techfile/analytics";
import { sanitizeDownloadFilename, validateGenerateBody } from "../src/techfile/validation";
import { EventCategory } from "../src/techfile/models";

const SAMPLE_PATH = path.resolve(process.cwd(), "samples/sample_traces.jsonl");
const SAMPLE_TEXT = fs.readFileSync(SAMPLE_PATH, "utf-8");

test("integrity: canonicalJson preserves and sorts nested keys", () => {
  const a = canonicalJson({ z: 1, a: { d: 2, b: 3 } });
  const b = canonicalJson({ a: { b: 3, d: 2 }, z: 1 });
  assert.equal(a, b);
  assert.equal(a, '{"a":{"b":3,"d":2},"z":1}');

  const h1 = computeEvidenceItemHash({
    category: "operational_log",
    articles: ["Article 12"],
    annex_sections: ["3. Monitoring"],
    details: { severities: { info: 5, error: 1 }, metrics_summary: { latency_ms: { mean: 100 } } },
    source_events: ["evt-1"],
  });
  const h2 = computeEvidenceItemHash({
    category: "operational_log",
    articles: ["Article 12"],
    annex_sections: ["3. Monitoring"],
    details: { severities: { info: 5, error: 2 }, metrics_summary: { latency_ms: { mean: 100 } } },
    source_events: ["evt-1"],
  });
  assert.equal(h1.length, 64);
  assert.notEqual(h1, h2, "Nested severity mutation MUST change SHA-256 integrity hash");
});

test("integrity: hash chain detects tampering", () => {
  const parser = new TraceParser();
  const events = parser.parseText(SAMPLE_TEXT, "sample_traces.jsonl");
  const gen = new TechnicalFileGenerator("Sys", "1.0", "Prov", "Purpose");
  const tf = gen.generate(events);
  const packet = tf.evidence_packet!;

  const ok = verifyEvidencePacket(packet);
  assert.equal(ok.valid, true);
  assert.equal(ok.chain_valid, true);
  assert.equal(ok.root_hash_matches, true);

  // Tamper with an item detail
  const tampered = structuredClone(packet);
  (tampered.items[0].details as Record<string, unknown>).count = 999999;
  const bad = verifyEvidencePacket(tampered);
  assert.equal(bad.valid, false);
});

test("parser: loads sample JSONL with strict timestamps and pseudonymization", () => {
  const parser = new TraceParser();
  const { events, report } = parser.ingestText(SAMPLE_TEXT, "sample_traces.jsonl", {
    redactIdentifiers: true,
  });
  assert.equal(events.length, 15);
  assert.equal(report.detected_format, "jsonl");
  assert.equal(report.malformed_records, 0);
  assert.equal(report.duplicate_count, 0);
  assert.ok(events[0].user_id?.startsWith("usr-"));
  assert.ok(events[0].event_hash && events[0].event_hash.length === 64);
});

test("parser: does not fabricate missing/invalid timestamps and detects duplicates", () => {
  const parser = new TraceParser();
  const raw = [
    JSON.stringify({ event_id: "d-1", message: "ok event", category: "inference" }),
    JSON.stringify({
      event_id: "d-1",
      timestamp: "not-a-date",
      message: "duplicate event",
      category: "error",
    }),
    "{broken json",
  ].join("\n");

  const { events, report } = parser.ingestText(raw, "test.jsonl");
  assert.equal(events.length, 3);
  assert.equal(events[0].timestamp_status, "missing");
  assert.equal(events[0].timestamp, "");
  assert.equal(events[1].timestamp_status, "invalid");
  assert.equal(events[1].duplicate_of, "d-1");
  assert.equal(report.duplicate_count, 1);
  assert.equal(report.malformed_records, 1);
  assert.ok(report.issues.length >= 3);
  assert.ok(report.quality_score < 100);
});

test("parser: ingests CSV, YAML, XML, and bounded ZIP safely", async () => {
  const parser = new TraceParser();

  // CSV
  const csv = [
    "event_id,timestamp,source,category,message,latency_ms",
    'c-1,2026-12-28T08:00:00Z,api,inference,"Score, ok",120.5',
  ].join("\n");
  const csvRes = parser.ingestText(csv, "traces.csv");
  assert.equal(csvRes.report.detected_format, "csv");
  assert.equal(csvRes.events.length, 1);
  assert.equal(csvRes.events[0].message, "Score, ok");
  assert.equal(csvRes.events[0].metrics.latency_ms, 120.5);

  // YAML
  const yaml = `- event_id: y-1\n  timestamp: 2026-12-28T09:00:00Z\n  category: security\n  message: Auth check\n`;
  const yamlRes = parser.ingestText(yaml, "traces.yaml");
  assert.equal(yamlRes.report.detected_format, "yaml");
  assert.equal(yamlRes.events.length, 1);
  assert.equal(yamlRes.events[0].category, EventCategory.SECURITY);

  // XML
  const xml = `<?xml version="1.0"?><events><event id="x-1"><timestamp>2026-12-28T10:00:00Z</timestamp><category>audit</category><message>Daily &amp; verified</message></event></events>`;
  const xmlRes = parser.ingestText(xml, "traces.xml");
  assert.equal(xmlRes.report.detected_format, "xml");
  assert.equal(xmlRes.events.length, 1);
  assert.equal(xmlRes.events[0].message, "Daily & verified");

  // ZIP (including unsupported file extension that MUST be skipped and neutralized traversal)
  const zip = new JSZip();
  zip.file("batch1.jsonl", JSON.stringify({ event_id: "z-1", timestamp: "2026-12-28T11:00:00Z", category: "inference", message: "ok" }));
  zip.file("payload.exe", "binary-ignored");
  const buf = await zip.generateAsync({ type: "nodebuffer" });
  const zipRes = await parser.ingestZipBuffer(buf, "bundle.zip");
  assert.equal(zipRes.report.detected_format, "zip");
  assert.equal(zipRes.events.length, 1);
  assert.equal(zipRes.events[0].event_id, "z-1");
  assert.ok(zipRes.report.issues.some((i) => i.reason.includes("Skipped unsupported file extension")));
});

test("mapper: detects contradictions and sets provenance explicitly", () => {
  const parser = new TraceParser();
  const mapper = new AIActMapper();
  const events = parser.parseObjects([
    {
      event_id: "c-1",
      timestamp: "2026-12-28T08:00:00Z",
      category: "human_oversight",
      human_action: "approve",
      risk_flag: true,
      severity: "error",
      message: "Approved risky error",
    },
  ]);
  const mapping = mapper.mapEvent(events[0]);
  assert.equal(mapping.provenance, "requires_verification");
  assert.ok(mapping.contradictions.length >= 2);
  assert.ok(mapping.explanation.length > 20);
});

test("generator: aggregates articles across >20 events (no truncation bug) and scores empty input honestly", () => {
  const parser = new TraceParser();
  const gen = new TechnicalFileGenerator("Sys", "1.0", "Prov", "Purpose");

  // Empty input check
  const emptyTf = gen.generate([]);
  const s3Empty = emptyTf.sections.find((s) => s.section_id === "S3")!;
  assert.equal(s3Empty.completeness, 0);
  assert.equal(s3Empty.provenance, "missing");

  // 25 inference events where event #25 carries a risk_flag (Article 9)
  const objs = Array.from({ length: 25 }, (_, i) => ({
    event_id: `inf-${i + 1}`,
    timestamp: "2026-12-28T08:00:00Z",
    category: "inference",
    message: `Inference ${i + 1}`,
    ...(i === 24 ? { risk_flag: true } : {}),
  }));
  const events = parser.parseObjects(objs);
  const tf = gen.generate(events);
  const opLog = tf.evidence_packet!.items.find((i) => i.category === "operational_log")!;
  assert.ok(opLog.total_source_events === 24);

  const riskItem = tf.evidence_packet!.items.find((i) => i.category === "risk_signal")!;
  assert.ok(riskItem.articles.some((a) => a.includes("Article 9")));
});

test("frameworks, risk register, and analytics derive strictly from real events", () => {
  const parser = new TraceParser();
  const events = parser.parseText(SAMPLE_TEXT, "sample_traces.jsonl");

  const fws = evaluateAllFrameworks(events);
  assert.equal(fws.length, 4);
  assert.ok(fws.some((f) => f.framework_id === "iso-42001"));
  assert.ok(fws.some((f) => f.framework_id === "nist-ai-rmf"));

  const risks = buildInitialRiskRegister(events);
  assert.ok(risks.length >= 2);
  assert.equal(risks[0].residual_score, null, "Residual risk must never be fabricated");

  const analytics = buildAnalytics(events);
  assert.equal(analytics.total_events, 15);
  assert.ok(analytics.model_versions.length >= 2);
  assert.ok(analytics.alerts.length >= 1);
});

test("validation: sanitizes filenames and rejects invalid bodies", () => {
  assert.equal(sanitizeDownloadFilename('TF-123"\r\nX-Inject: 1/../../bad'), "TF-123X-Inject1bad");
  assert.equal(validateGenerateBody(null).ok, false);
  assert.equal(validateGenerateBody({ tracesText: "{}" }).ok, true);
});

test("report exports 2.0: CSV escaping, formula neutralization, MD/JSON/DOCX/PDF with risks & oversight notes", async () => {
  // RFC-4180 quoting and spreadsheet formula neutralization
  assert.equal(escapeCsvCell("plain"), "plain");
  assert.equal(escapeCsvCell('a, "b"'), '"a, ""b"""');
  assert.equal(escapeCsvCell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
  assert.equal(escapeCsvCell("+1+2"), "'+1+2");
  assert.equal(escapeCsvCell("-1+2"), "'-1+2");
  assert.equal(escapeCsvCell("@SUM(A1:A2)"), "'@SUM(A1:A2)");

  const parser = new TraceParser();
  const events = parser.parseText(SAMPLE_TEXT, "sample_traces.jsonl");
  const gen = new TechnicalFileGenerator("Test Sys", "1.0", "Cloud Dynasty", "Testing exports");
  const tf = gen.generate(events);
  const risks = buildInitialRiskRegister(events);
  risks.push({
    ...risks[0],
    risk_id: "RSK-999",
    title: "=HYPERLINK(\"https://example.invalid\",\"click\")",
    owner: "+reviewer",
    mitigation: "Verified guardrail, \"quote\" check",
  });
  const oversightNotes = {
    "evt-001": "Reviewed override rationale and confirmed escalation.",
  };

  const rb = new ReportBuilder(tf, { risks, oversightNotes });

  const md = rb.toMarkdown();
  assert.ok(md.includes("CLOUD DYNASTY"));
  assert.ok(md.includes("## Table of Contents"));
  assert.ok(md.includes("## Risk Register Appendix"));
  assert.ok(md.includes("## Human Oversight Reviewer Notes"));
  assert.ok(md.includes("Reviewed override rationale"));

  const parsedJson = JSON.parse(rb.toJson());
  assert.equal(parsedJson.file_id, tf.file_id);
  assert.ok(Array.isArray(parsedJson.risk_register));
  assert.equal(parsedJson.oversight_notes["evt-001"], oversightNotes["evt-001"]);

  const evidenceCsv = rb.toEvidenceCsv();
  assert.ok(evidenceCsv.startsWith("item_id,title,category,provenance"));
  assert.ok(evidenceCsv.includes(tf.evidence_packet!.items[0].item_id));

  const risksCsv = rb.toRisksCsv();
  assert.ok(risksCsv.startsWith("risk_id,title,category"));
  assert.ok(risksCsv.includes("RSK-999"));
  assert.ok(risksCsv.includes("'=HYPERLINK("), "Formula-like risk title must be neutralized");
  assert.ok(risksCsv.includes("'+reviewer"), "Leading + owner must be neutralized");
  assert.ok(risksCsv.includes('"Verified guardrail, ""quote"" check"'));

  const gapsCsv = rb.toGapsCsv();
  assert.ok(gapsCsv.startsWith("section_id,section_title,completeness_pct"));
  assert.ok(gapsCsv.includes("S1,"));

  const docx = await rb.toDocxBuffer();
  assert.ok(docx.byteLength > 2000);
  assert.equal(docx.subarray(0, 2).toString("utf8"), "PK");

  const pdf = await rb.toPdfBuffer();
  assert.ok(pdf.byteLength > 2000);
  assert.ok(pdf.subarray(0, 5).toString("utf8").startsWith("%PDF-"));
});
