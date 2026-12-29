import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { TraceParser } from "../src/techfile/parser";
import { TechnicalFileGenerator } from "../src/techfile/generator";
import { buildInitialRiskRegister } from "../src/techfile/risk";
import { ReportBuilder } from "../src/techfile/report";
import {
  diffRulePacks,
  evaluateCustomRulePack,
  validateRulePack,
} from "../src/techfile/rulePacks";
import {
  compareBatchSnapshots,
  extractSnapshotFromTechnicalFile,
} from "../src/techfile/drift";
import { runCli } from "../src/techfile/cli";
import { createApp } from "../server";

async function buildSampleBundle() {
  const raw = await fs.readFile("samples/sample_traces.jsonl", "utf-8");
  const parser = new TraceParser();
  const { events } = parser.ingestText(raw, "sample_traces.jsonl");
  const gen = new TechnicalFileGenerator(
    "Demo High-Risk AI System",
    "1.0.0",
    "Cloud Dynasty Labs",
    "Phase F3 verification sample."
  );
  const tf = gen.generate(events, null, null, { redacted: true });
  const risks = buildInitialRiskRegister(events);
  return { events, tf, risks };
}

test("phasef3: modular ReportBuilder generates valid standalone risk-pdf and audit-pdf buffers", async () => {
  const { tf, risks } = await buildSampleBundle();
  const rb = new ReportBuilder(tf, {
    risks,
    oversightNotes: { "EVT-1": "[APPROVED by qa@example.com @ 2026-12-29 00:00:00Z] Verified." },
  });

  const riskPdf = await rb.toRiskPdfBuffer();
  assert.ok(riskPdf.subarray(0, 5).toString("ascii") === "%PDF-");
  assert.ok(riskPdf.length > 1000, "Risk Assessment PDF should contain rendered content");

  const auditPdf = await rb.toAuditPdfBuffer();
  assert.ok(auditPdf.subarray(0, 5).toString("ascii") === "%PDF-");
  assert.ok(auditPdf.length > 1000, "Audit Trail PDF should contain rendered content");

  // Backward-compatible methods continue to work via facade
  assert.ok(rb.toEvidenceCsv().includes("integrity_hash"));
  assert.ok(rb.toMarkdown().includes(tf.file_id));
});

test("phasef3: custom rule pack validation, ReDoS-safe evaluation, and version diffing", async () => {
  const { events } = await buildSampleBundle();

  const badCheck = validateRulePack({ pack_id: "x", name: "Bad", version: "1.0", rules: [] });
  assert.equal(badCheck.ok, false);

  const dupCheck = validateRulePack({
    pack_id: "dup",
    name: "Dup",
    version: "1.0",
    rules: [
      { rule_id: "R1", title: "One", article_ref: "Art. 9", severity: "high", keywords: ["risk"] },
      { rule_id: "R1", title: "Two", article_ref: "Art. 10", severity: "low", keywords: ["x"] },
    ],
  });
  assert.equal(dupCheck.ok, false);

  const baseRes = validateRulePack({
    pack_id: "eu-fin",
    name: "EU FinTech Overlay",
    version: "1.0.0",
    rules: [
      {
        rule_id: "FIN-01",
        title: "Human override tracking",
        article_ref: "Article 14",
        severity: "high",
        categories: ["human_oversight", "override"],
      },
      {
        rule_id: "FIN-02",
        title: "Legacy keyword check",
        article_ref: "Article 15",
        severity: "low",
        keywords: ["legacy-unused"],
      },
    ],
  });
  assert.equal(baseRes.ok, true);

  const nextRes = validateRulePack({
    pack_id: "eu-fin",
    name: "EU FinTech Overlay",
    version: "2.0.0",
    rules: [
      {
        rule_id: "FIN-01",
        title: "Human override tracking",
        article_ref: "Article 14",
        severity: "critical",
        categories: ["human_oversight", "override"],
      },
      {
        rule_id: "FIN-03",
        title: "Error signal monitoring",
        article_ref: "Article 9",
        severity: "medium",
        categories: ["error"],
      },
    ],
  });
  assert.equal(nextRes.ok, true);

  if (baseRes.ok && nextRes.ok) {
    const evalReport = evaluateCustomRulePack(events, baseRes.pack);
    assert.equal(evalReport.total_events_evaluated, events.length);
    assert.ok(evalReport.results[0].matched_count >= 1);

    const diff = diffRulePacks(baseRes.pack, nextRes.pack);
    assert.equal(diff.added.length, 1);
    assert.equal(diff.added[0].rule_id, "FIN-03");
    assert.equal(diff.removed.length, 1);
    assert.equal(diff.removed[0].rule_id, "FIN-02");
    assert.equal(diff.modified.length, 1);
    assert.deepEqual(diff.modified[0].changes, ["severity"]);
  }
});

test("phasef3: cross-batch drift engine detects regressions, improvements, and model changes", async () => {
  const { tf } = await buildSampleBundle();
  const baseSnap = extractSnapshotFromTechnicalFile(tf, "v1.0.0");

  const candTf = structuredClone(tf);
  candTf.file_id = "TF-CANDIDATE";
  candTf.system_version = "2.0.0";
  const stats = (candTf.evidence_packet!.summary_stats as Record<string, unknown>);
  stats.risk_flags = Number(stats.risk_flags ?? 0) + 4;
  stats.categories = { ...((stats.categories as Record<string, unknown>) ?? {}), error: 5 };
  stats.unique_model_versions = ["model-v2.0"];

  const candSnap = extractSnapshotFromTechnicalFile(candTf, "v2.0.0");
  const report = compareBatchSnapshots(baseSnap, candSnap);

  assert.equal(report.overall_status, "regressed");
  assert.ok(report.models_added.includes("model-v2.0"));
  assert.ok(report.alerts.some((a) => a.metric === "risk_flags" && a.severity === "critical"));
  assert.ok(report.alerts.some((a) => a.metric === "error_rate_pct"));
});

test("phasef3: /api/v1 governance endpoints, standalone PDF exports, and CLI subcommands", async () => {
  const app = await createApp({ isProduction: true, rateLimitMax: 200 });
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "techfile-f3-"));
  try {
    const { tf, risks } = await buildSampleBundle();

    // OpenAPI documents new Governance paths and PDF presets
    const oaRes = await fetch(`${baseUrl}/api/v1/openapi.json`);
    assert.equal(oaRes.status, 200);
    const oa = await oaRes.json();
    assert.ok(oa.paths["/rule-packs/validate"]);
    assert.ok(oa.paths["/rule-packs/diff"]);
    assert.ok(oa.paths["/drift/compare"]);
    const fmtEnum: string[] =
      oa.paths["/export/{format}"].post.parameters[0].schema.enum;
    assert.ok(fmtEnum.includes("risk-pdf") && fmtEnum.includes("audit-pdf"));

    // Standalone PDF export endpoints
    for (const fmt of ["risk-pdf", "audit-pdf"] as const) {
      const r = await fetch(`${baseUrl}/api/v1/export/${fmt}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ technicalFile: tf, risks, oversightNotes: {} }),
      });
      assert.equal(r.status, 200);
      assert.equal(r.headers.get("content-type"), "application/pdf");
      const bytes = Buffer.from(await r.arrayBuffer());
      assert.equal(bytes.subarray(0, 5).toString("ascii"), "%PDF-");
    }

    // Rule pack validate & diff endpoints
    const pack1 = {
      pack_id: "p",
      name: "Pack",
      version: "1.0.0",
      rules: [{ rule_id: "R1", title: "A", article_ref: "Art. 9", severity: "low", keywords: ["risk"] }],
    };
    const pack2 = {
      pack_id: "p",
      name: "Pack",
      version: "1.1.0",
      rules: [{ rule_id: "R1", title: "A", article_ref: "Art. 9", severity: "high", keywords: ["risk"] }],
    };
    const valRes = await fetch(`${baseUrl}/api/v1/rule-packs/validate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rulePack: pack1 }),
    });
    assert.equal(valRes.status, 200);
    assert.equal((await valRes.json()).valid, true);

    const diffRes = await fetch(`${baseUrl}/api/v1/rule-packs/diff`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ base: pack1, next: pack2 }),
    });
    assert.equal(diffRes.status, 200);
    const diffJson = await diffRes.json();
    assert.equal(diffJson.modified.length, 1);

    // Drift compare endpoint
    const driftRes = await fetch(`${baseUrl}/api/v1/drift/compare`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ baseline: tf, candidate: tf }),
    });
    assert.equal(driftRes.status, 200);
    assert.equal((await driftRes.json()).overall_status, "stable");

    // CLI generate with risk-pdf & audit-pdf + diff-rules + compare
    const origLog = console.log;
    const logs: string[] = [];
    console.log = (...args: unknown[]) => logs.push(args.join(" "));
    try {
      await runCli([
        "-i",
        "samples/sample_traces.jsonl",
        "-o",
        tmpDir,
        "--format",
        "json,risk-pdf,audit-pdf",
      ]);
      const genSummary = JSON.parse(logs[logs.length - 1]);
      assert.equal(genSummary.written.length, 3);

      const p1Path = path.join(tmpDir, "p1.json");
      const p2Path = path.join(tmpDir, "p2.json");
      await fs.writeFile(p1Path, JSON.stringify(pack1));
      await fs.writeFile(p2Path, JSON.stringify(pack2));
      await runCli(["diff-rules", p1Path, p2Path]);
      assert.equal(JSON.parse(logs[logs.length - 1]).modified.length, 1);

      const tfJsonPath = path.resolve(process.cwd(), genSummary.written[0]);
      await runCli(["compare", tfJsonPath, tfJsonPath]);
      assert.equal(JSON.parse(logs[logs.length - 1]).overall_status, "stable");
    } finally {
      console.log = origLog;
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
