import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { createApp } from "../server";

const SAMPLE_PATH = path.resolve(process.cwd(), "samples/sample_traces.jsonl");
const SAMPLE_TEXT = fs.readFileSync(SAMPLE_PATH, "utf-8");

async function startTestServer(options?: {
  isProduction?: boolean;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
}): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  const app = await createApp({
    isProduction: options?.isProduction ?? true,
    rateLimitMax: options?.rateLimitMax ?? 100,
    rateLimitWindowMs: options?.rateLimitWindowMs ?? 60_000,
  });
  const server: Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

test("api: production mode Express 5 app boots, serves /api/health, /api/frameworks, and JSON 404 for unknown /api paths", async () => {
  const { baseUrl, close } = await startTestServer({ isProduction: true });
  try {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, "ok");
    assert.equal(health.version, "2.1.0");

    const fwRes = await fetch(`${baseUrl}/api/frameworks`);
    assert.equal(fwRes.status, 200);
    const fwBody = await fwRes.json();
    assert.equal(fwBody.frameworks.length, 4);

    const missingRes = await fetch(`${baseUrl}/api/does-not-exist`);
    assert.equal(missingRes.status, 404);
    const missingBody = await missingRes.json();
    assert.equal(missingBody.error, "API endpoint not found.");
  } finally {
    await close();
  }
});

test("api: /api/generate validates payloads and applies custom alert thresholds", async () => {
  const { baseUrl, close } = await startTestServer();
  try {
    const badRes = await fetch(`${baseUrl}/api/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(["not", "an", "object"]),
    });
    assert.equal(badRes.status, 400);

    const okRes = await fetch(`${baseUrl}/api/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        tracesText: SAMPLE_TEXT,
        systemName: "Integration Test System",
        thresholds: {
          maxErrorRate: 0,
          maxLatencyMs: 50,
          minConfidence: 0.99,
          maxRiskFlags: 0,
        },
      }),
    });
    assert.equal(okRes.status, 200);
    const body = await okRes.json();
    assert.equal(body.technicalFile.system_name, "Integration Test System");
    assert.equal(body.analytics.thresholds.maxLatencyMs, 50);
    assert.ok(body.analytics.alerts.length >= 2);
  } finally {
    await close();
  }
});

test("api: /api/export strictly validates nested risks/oversightNotes and sanitizes CSV & filenames", async () => {
  const { baseUrl, close } = await startTestServer();
  try {
    const genRes = await fetch(`${baseUrl}/api/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tracesText: SAMPLE_TEXT }),
    });
    const gen = await genRes.json();

    // Non-array risks must be rejected
    const badRisksRes = await fetch(`${baseUrl}/api/export/risks-csv`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ technicalFile: gen.technicalFile, risks: "invalid" }),
    });
    assert.equal(badRisksRes.status, 400);

    // Oversized risks array (>500) must be rejected
    const hugeRisksRes = await fetch(`${baseUrl}/api/export/risks-csv`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        technicalFile: gen.technicalFile,
        risks: Array.from({ length: 501 }, (_, i) => ({ risk_id: `R-${i}`, title: "x" })),
      }),
    });
    assert.equal(hugeRisksRes.status, 400);

    // Valid risks CSV with formula injection attempt and malicious file_id
    const csvRes = await fetch(`${baseUrl}/api/export/risks-csv`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        technicalFile: { ...gen.technicalFile, file_id: 'TF-API"\r\nEvil' },
        risks: [
          {
            risk_id: "RSK-API",
            title: "=CMD|'calc'!A0",
            probability: 4,
            impact: 5,
            residual_probability: 2,
            residual_impact: 3,
            owner: "+admin",
            status: "mitigating",
          },
        ],
        oversightNotes: { "evt-001": "Checked by reviewer." },
      }),
    });
    assert.equal(csvRes.status, 200);
    const cd = csvRes.headers.get("content-disposition") ?? "";
    assert.equal(cd, 'attachment; filename="TF-APIEvil_risk_register.csv"');
    const csvText = await csvRes.text();
    assert.ok(csvText.includes("'=CMD|'calc'!A0"));
    assert.ok(csvText.includes("'+admin"));
    assert.ok(csvText.includes(",6,mitigating,"));

    // Valid PDF and DOCX exports
    const pdfRes = await fetch(`${baseUrl}/api/export/pdf`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        technicalFile: gen.technicalFile,
        risks: gen.risks,
        oversightNotes: { "evt-001": "Verified." },
      }),
    });
    assert.equal(pdfRes.status, 200);
    const pdfBuf = Buffer.from(await pdfRes.arrayBuffer());
    assert.ok(pdfBuf.subarray(0, 5).toString("utf8").startsWith("%PDF-"));

    const docxRes = await fetch(`${baseUrl}/api/export/docx`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        technicalFile: gen.technicalFile,
        risks: gen.risks,
        oversightNotes: { "evt-001": "Verified." },
      }),
    });
    assert.equal(docxRes.status, 200);
    const docxBuf = Buffer.from(await docxRes.arrayBuffer());
    assert.equal(docxBuf.subarray(0, 2).toString("utf8"), "PK");
  } finally {
    await close();
  }
});

test("api: rate limiter returns 429 when limit exceeded", async () => {
  const { baseUrl, close } = await startTestServer({ rateLimitMax: 2, rateLimitWindowMs: 10_000 });
  try {
    assert.equal((await fetch(`${baseUrl}/api/health`)).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/health`)).status, 200);
    const third = await fetch(`${baseUrl}/api/health`);
    assert.equal(third.status, 429);
  } finally {
    await close();
  }
});
