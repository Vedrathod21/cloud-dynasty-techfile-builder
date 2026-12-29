import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { TraceParser } from "../src/techfile/parser";
import { TechnicalFileGenerator } from "../src/techfile/generator";
import { verifyEvidencePacket } from "../src/techfile/integrity";
import {
  MAX_EVIDENCE_ITEMS,
  validateEvidencePacketPayload,
} from "../src/techfile/validation";
import { ingestTraceStream } from "../src/techfile/streaming";
import {
  exportWorkspacesBackupJson,
  parseWorkspacesBackupJson,
  type LocalSystemWorkspace,
} from "../client/src/workspaceStore";
import { buildLiveMarkdownPreview } from "../client/src/markdownPreview";
import { createApp } from "../server";

const SAMPLE_PATH = path.resolve(process.cwd(), "samples/sample_traces.jsonl");
const SAMPLE_TEXT = fs.readFileSync(SAMPLE_PATH, "utf-8");

function buildSamplePacket() {
  const events = new TraceParser().parseText(SAMPLE_TEXT, "sample_traces.jsonl", {
    redactIdentifiers: true,
  });
  const tf = new TechnicalFileGenerator(
    "F2 Test System",
    "2.1.0",
    "Cloud Dynasty",
    "Validate Phase F2 integrity and hardening controls."
  ).generate(events, null, null, { redacted: true });
  return { tf, packet: tf.evidence_packet! };
}

test("phasef2: verifyEvidencePacket strictly rejects stripped hash_chain or manifest_root_hash", () => {
  const { packet } = buildSamplePacket();

  const strictOk = verifyEvidencePacket(packet);
  assert.equal(strictOk.valid, true);
  assert.equal(strictOk.strict_mode, true);
  assert.equal(strictOk.chain_present, true);
  assert.equal(strictOk.root_hash_present, true);
  assert.equal(strictOk.warnings.length, 0);

  // Attacker strips hash_chain
  const noChain = { ...packet, hash_chain: [] };
  const badChain = verifyEvidencePacket(noChain);
  assert.equal(badChain.valid, false);
  assert.equal(badChain.chain_present, false);
  assert.equal(badChain.chain_valid, false);
  assert.ok(badChain.warnings.some((w) => /hash_chain/i.test(w)));

  // Attacker strips manifest_root_hash
  const noRoot = { ...packet, manifest_root_hash: undefined };
  const badRoot = verifyEvidencePacket(noRoot);
  assert.equal(badRoot.valid, false);
  assert.equal(badRoot.root_hash_present, false);
  assert.equal(badRoot.root_hash_matches, false);
  assert.ok(badRoot.warnings.some((w) => /manifest_root_hash/i.test(w)));

  // Explicit legacy opt-in succeeds with warnings
  const legacyOk = verifyEvidencePacket(
    { ...packet, hash_chain: [], manifest_root_hash: undefined },
    { allowLegacyWithoutChain: true }
  );
  assert.equal(legacyOk.valid, true);
  assert.equal(legacyOk.strict_mode, false);
  assert.ok(legacyOk.warnings.length >= 2);
});

test("phasef2: validateEvidencePacketPayload enforces structure and item-count caps on crypto endpoints", async () => {
  const { packet } = buildSamplePacket();

  assert.equal(validateEvidencePacketPayload(packet).ok, true);
  assert.equal(validateEvidencePacketPayload(null).ok, false);
  assert.equal(validateEvidencePacketPayload({ packet_id: "", items: [] }).ok, false);

  const tooMany = validateEvidencePacketPayload({
    packet_id: "PKT-OVERFLOW",
    items: Array.from({ length: MAX_EVIDENCE_ITEMS + 1 }, (_, i) => ({
      item_id: `EV-${i}`,
      category: "test",
      articles: [],
      annex_sections: [],
      source_events: [],
      details: {},
    })),
  });
  assert.equal(tooMany.ok, false);
  if (!tooMany.ok) {
    assert.equal(tooMany.status, 413);
  }

  // Verify live Express /api/v1 endpoints enforce strict packet validation and strict mode
  const app = await createApp({ isProduction: true, rateLimitMax: 100 });
  const server: Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  try {
    const badVerify = await fetch(`${baseUrl}/api/v1/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ evidencePacket: { packet_id: "X", items: ["not-an-object"] } }),
    });
    assert.equal(badVerify.status, 400);

    const strippedVerify = await fetch(`${baseUrl}/api/v1/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        evidencePacket: { ...packet, hash_chain: [], manifest_root_hash: undefined },
      }),
    });
    assert.equal(strippedVerify.status, 200);
    assert.equal((await strippedVerify.json()).valid, false);

    const badSign = await fetch(`${baseUrl}/api/v1/sign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ evidencePacket: { packet_id: "BAD" } }),
    });
    assert.equal(badSign.status, 400);

    const badVerifySig = await fetch(`${baseUrl}/api/v1/verify-signature`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        evidencePacket: { packet_id: "BAD", items: [] },
        signatureEnvelope: [],
      }),
    });
    assert.equal(badVerifySig.status, 400);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

test("phasef2: workspace backup JSON export/import round-trips and rejects malformed files", () => {
  const { tf } = buildSamplePacket();
  const sampleWorkspace: LocalSystemWorkspace = {
    id: "ws-1",
    systemName: "Backup Test System",
    systemVersion: "2.1.0",
    provider: "Cloud Dynasty",
    intendedPurpose: "Backup round-trip check",
    tracesText: SAMPLE_TEXT,
    redactIdentifiers: true,
    thresholds: { maxErrorRate: 5, maxLatencyMs: 2000, minConfidence: 0.75, maxRiskFlags: 2 },
    technicalFile: tf,
    risks: [],
    oversightNotes: { "evt-1": "Reviewed" },
    oversightDecisions: {},
    signatureEnvelope: null,
    updatedAt: "2026-12-28T21:00:00.000Z",
  };

  const json = exportWorkspacesBackupJson([sampleWorkspace]);
  const parsed = parseWorkspacesBackupJson(json);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.workspaces.length, 1);
    assert.equal(parsed.workspaces[0].systemName, "Backup Test System");
    assert.equal(parsed.workspaces[0].oversightNotes["evt-1"], "Reviewed");
  }

  assert.equal(parseWorkspacesBackupJson("not json").ok, false);
  assert.equal(parseWorkspacesBackupJson('{"foo":"bar"}').ok, false);
  assert.equal(parseWorkspacesBackupJson('{"workspaces":["bad"]}').ok, false);

  const md = buildLiveMarkdownPreview(tf);
  assert.ok(md.includes("# TECHNICAL FILE — F2 Test System"));
  assert.ok(md.includes(tf.file_id));
});

test("phasef2: streaming benchmark ingests 50,000 NDJSON records cleanly and truncates at limit", async () => {
  const count = 50_000;
  function* generateLines(n: number) {
    for (let i = 0; i < n; i += 1) {
      yield `${JSON.stringify({
        event_id: `bench-${i}`,
        timestamp: "2026-12-28T10:00:00Z",
        category: i % 20 === 0 ? "error" : "inference",
        latency_ms: 40 + (i % 100),
        message: "Benchmark event",
      })}\n`;
    }
  }

  const startMs = Date.now();
  const res = await ingestTraceStream(Readable.from(generateLines(count)), {
    format: "jsonl",
    sourceName: "bench_50k.ndjson",
    redactIdentifiers: true,
  });
  const elapsedMs = Date.now() - startMs;

  assert.equal(res.events.length, count);
  assert.equal(res.truncated, false);
  assert.equal(res.report.malformed_records, 0);
  assert.ok(elapsedMs < 30_000, `Expected 50k stream to finish under 30s, took ${elapsedMs}ms`);

  // Verify 50,001st record hits hard cap cleanly
  const overRes = await ingestTraceStream(Readable.from(generateLines(count + 1)), {
    format: "jsonl",
    sourceName: "bench_over.ndjson",
  });
  assert.equal(overRes.events.length, count);
  assert.equal(overRes.truncated, true);
  console.log(`Streaming benchmark: 50,000 NDJSON records ingested in ${elapsedMs}ms`);
});
