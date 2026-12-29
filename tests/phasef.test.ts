import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { TraceParser } from "../src/techfile/parser";
import { TechnicalFileGenerator } from "../src/techfile/generator";
import {
  getActivePublicKeyInfo,
  signEvidenceManifest,
  verifyEvidenceManifestSignature,
} from "../src/techfile/signing";
import { ingestTraceStream } from "../src/techfile/streaming";
import { runCli } from "../src/techfile/cli";
import { formatOversightNotesForExport } from "../client/src/workspaceStore";
import { createApp } from "../server";

const SAMPLE_PATH = path.resolve(process.cwd(), "samples/sample_traces.jsonl");
const SAMPLE_TEXT = fs.readFileSync(SAMPLE_PATH, "utf-8");

test("phasef: Ed25519 sign & verify round-trip detects tampering and labels ephemeral key honestly", () => {
  const prevKey = process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM;
  delete process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM;

  try {
    const parser = new TraceParser();
    const { events } = parser.ingestText(SAMPLE_TEXT, "sample_traces.jsonl", {
      redactIdentifiers: true,
    });
    const tf = new TechnicalFileGenerator(
      "Sign Test System",
      "1.0.0",
      "Cloud Dynasty",
      "Verify detached Ed25519 signing and tamper detection."
    ).generate(events, null, null, { redacted: true });
    const packet = tf.evidence_packet!;
    const keyInfo = getActivePublicKeyInfo();
    assert.equal(keyInfo.algorithm, "ed25519");
    assert.equal(keyInfo.key_source, "ephemeral_session");

    const env = signEvidenceManifest(packet);
    assert.equal(env.algorithm, "ed25519");
    assert.equal(env.key_source, "ephemeral_session");
    assert.ok(env.authenticity_notice.includes("ephemeral"));

    const okResult = verifyEvidenceManifestSignature(packet, env);
    assert.equal(okResult.valid, true);
    assert.equal(okResult.signature_verified, true);
    assert.equal(okResult.manifest_matches_packet, true);
    assert.equal(okResult.payload_digest_matches, true);

    // Tamper manifest root hash
    const tamperedRoot = {
      ...packet,
      manifest_root_hash: "0".repeat(64),
    };
    const badRootResult = verifyEvidenceManifestSignature(tamperedRoot, env);
    assert.equal(badRootResult.valid, false);
    assert.equal(badRootResult.manifest_matches_packet, false);

    // Tamper item_count by removing one item
    const tamperedItems = {
      ...packet,
      items: packet.items.slice(0, Math.max(0, packet.items.length - 1)),
    };
    const badItemsResult = verifyEvidenceManifestSignature(tamperedItems, env);
    assert.equal(badItemsResult.valid, false);
    assert.equal(badItemsResult.payload_digest_matches, false);
  } finally {
    if (prevKey !== undefined) {
      process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM = prevKey;
    }
  }
});

test("phasef: ingestTraceStream handles NDJSON, malformed lines, duplicates, CSV, and record/byte limits", async () => {
  const ndjsonLines = [
    JSON.stringify({
      event_id: "s-1",
      timestamp: "2026-01-01T10:00:00Z",
      category: "inference",
      message: "First streamed event",
    }),
    "{not valid json",
    JSON.stringify({
      event_id: "s-1",
      timestamp: "2026-01-01T10:00:01Z",
      category: "inference",
      message: "Duplicate streamed event",
    }),
    JSON.stringify({
      event_id: "s-2",
      timestamp: "2026-01-01T10:00:02Z",
      category: "human_oversight",
      human_action: "approved",
      message: "Reviewer approved decision",
    }),
  ].join("\n");

  const ndjsonRes = await ingestTraceStream(Readable.from([ndjsonLines]), {
    format: "jsonl",
    sourceName: "test.ndjson",
    redactIdentifiers: true,
  });
  assert.equal(ndjsonRes.report.detected_format, "jsonl");
  assert.deepEqual(ndjsonRes.report.sources_processed, ["test.ndjson"]);
  assert.equal(ndjsonRes.events.length, 3);
  assert.equal(ndjsonRes.report.malformed_records, 1);
  assert.equal(ndjsonRes.report.duplicate_count, 1);
  assert.ok(ndjsonRes.report.quality_score < 100 && ndjsonRes.report.quality_score > 0);
  assert.equal(ndjsonRes.truncated, false);

  // CSV stream
  const csvData = [
    "event_id,timestamp,category,message",
    'c-1,2026-01-01T12:00:00Z,decision,"Approved, with condition"',
    "c-2,2026-01-01T12:01:00Z,error,Timeout error",
  ].join("\n");
  const csvRes = await ingestTraceStream(Readable.from([csvData]), {
    format: "csv",
    sourceName: "test.csv",
  });
  assert.equal(csvRes.report.detected_format, "csv");
  assert.equal(csvRes.events.length, 2);
  assert.equal(csvRes.events[0].message, "Approved, with condition");

  // Record cap enforcement
  const cappedRes = await ingestTraceStream(Readable.from([ndjsonLines]), {
    format: "jsonl",
    maxRecords: 1,
  });
  assert.equal(cappedRes.events.length, 1);
  assert.equal(cappedRes.truncated, true);

  // Byte cap enforcement
  await assert.rejects(
    () =>
      ingestTraceStream(Readable.from([ndjsonLines]), {
        format: "jsonl",
        maxBytes: 32,
      }),
    /maximum size limit/i
  );
});

test("phasef: Node.js CLI writes requested exports and valid detached Ed25519 signature", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "techfile-cli-"));
  try {
    await runCli([
      "-i",
      "samples/sample_traces.jsonl",
      "-o",
      tmpDir,
      "--format",
      "md,json,csv",
      "--system",
      "CLI Smoke System",
      "--sign",
    ]);

    const files = await fsp.readdir(tmpDir);
    const mdFile = files.find((f) => f.endsWith("_technical_file.md"));
    const jsonFile = files.find((f) => f.endsWith("_technical_file.json"));
    const csvFile = files.find((f) => f.endsWith("_evidence.csv"));
    const sigFile = files.find((f) => f.endsWith("_signature.json"));

    assert.ok(mdFile && jsonFile && csvFile && sigFile);

    const parsedJson = JSON.parse(await fsp.readFile(path.join(tmpDir, jsonFile), "utf-8"));
    const parsedSig = JSON.parse(await fsp.readFile(path.join(tmpDir, sigFile), "utf-8"));

    const verify = verifyEvidenceManifestSignature(parsedJson.evidence_packet, parsedSig);
    assert.equal(verify.valid, true);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("phasef: formatOversightNotesForExport merges formal decision attribution into exported notes", () => {
  const merged = formatOversightNotesForExport(
    { "evt-1": "Freeform note", "evt-2": "Legacy note only" },
    {
      "evt-1": {
        event_id: "evt-1",
        status: "approved",
        operator: "alice.qa",
        note: "Confirmed human review",
        updated_at: "2026-12-28T10:20:30.000Z",
        history: [],
      },
    }
  );
  assert.equal(
    merged["evt-1"],
    "[APPROVED by alice.qa @ 2026-12-28 10:20:30Z] Confirmed human review"
  );
  assert.equal(merged["evt-2"], "Legacy note only");
});

test("phasef: /api/v1 OpenAPI 3.1, Ed25519 sign/verify, and raw /ingest-stream round-trip", async () => {
  const app = await createApp({ isProduction: true, rateLimitMax: 100 });
  const server: Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  try {
    // Health includes signing_key metadata
    const healthRes = await fetch(`${baseUrl}/api/v1/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.version, "2.1.0");
    assert.equal(health.signing_key.algorithm, "ed25519");

    // OpenAPI 3.1 spec
    const specRes = await fetch(`${baseUrl}/api/v1/openapi.json`);
    assert.equal(specRes.status, 200);
    const spec = await specRes.json();
    assert.equal(spec.openapi, "3.1.0");
    assert.equal(spec.info.version, "2.1.0");
    assert.ok(spec.paths["/ingest-stream"]);
    assert.ok(spec.paths["/sign"]);
    assert.ok(spec.paths["/verify-signature"]);

    // Streaming ingest raw NDJSON
    const streamRes = await fetch(
      `${baseUrl}/api/v1/ingest-stream?format=jsonl&systemName=StreamTest&sourceName=live.ndjson`,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-ndjson" },
        body: SAMPLE_TEXT,
      }
    );
    assert.equal(streamRes.status, 200);
    const streamBody = await streamRes.json();
    assert.equal(streamBody.technicalFile.system_name, "StreamTest");
    assert.equal(streamBody.stream_meta.format, "jsonl");
    assert.equal(streamBody.stream_meta.truncated, false);
    assert.ok(streamBody.events.length > 0);

    // Sign + verify-signature via /api/v1/*
    const packet = streamBody.technicalFile.evidence_packet;
    const signRes = await fetch(`${baseUrl}/api/v1/sign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ evidencePacket: packet }),
    });
    assert.equal(signRes.status, 200);
    const envelope = await signRes.json();
    assert.equal(envelope.algorithm, "ed25519");

    const verifyOkRes = await fetch(`${baseUrl}/api/v1/verify-signature`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ evidencePacket: packet, signatureEnvelope: envelope }),
    });
    assert.equal(verifyOkRes.status, 200);
    assert.equal((await verifyOkRes.json()).valid, true);

    const verifyBadRes = await fetch(`${baseUrl}/api/v1/verify-signature`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        evidencePacket: { ...packet, manifest_root_hash: "f".repeat(64) },
        signatureEnvelope: envelope,
      }),
    });
    assert.equal(verifyBadRes.status, 200);
    assert.equal((await verifyBadRes.json()).valid, false);

    // Public key export endpoint includes SHA-256 fingerprint
    const pubRes = await fetch(`${baseUrl}/api/v1/signing/public-key`);
    assert.equal(pubRes.status, 200);
    const pubInfo = await pubRes.json();
    assert.equal(pubInfo.algorithm, "ed25519");
    assert.match(pubInfo.fingerprint_sha256, /^[0-9a-f]{64}$/);
    assert.ok(pubInfo.public_key_pem.includes("BEGIN PUBLIC KEY"));

    // Zero-CDN HTML API reference docs
    const docsRes = await fetch(`${baseUrl}/api/v1/docs`);
    assert.equal(docsRes.status, 200);
    assert.ok((docsRes.headers.get("content-type") ?? "").includes("text/html"));
    const docsHtml = await docsRes.text();
    assert.ok(docsHtml.includes("/api/v1/openapi.json"));
    assert.ok(docsHtml.includes("/api/v1/signing/public-key"));

    // Oversized envelope guard
    const oversizedCheck = verifyEvidenceManifestSignature(packet, {
      ...envelope,
      signature_base64: "A".repeat(2048),
    });
    assert.equal(oversizedCheck.valid, false);
    assert.match(oversizedCheck.reason ?? "", /oversized/i);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

test("phasef: CLI keygen, verify, and openapi subcommands work end-to-end with env_configured signing key", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "techfile-cli-parity-"));
  const prevPriv = process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM;
  const prevPub = process.env.TECHFILE_SIGNING_PUBLIC_KEY_PEM;
  const prevExit = process.exitCode;

  try {
    // keygen
    const keysDir = path.join(tmpDir, "keys");
    await runCli(["keygen", "-o", keysDir]);
    const privPath = path.join(keysDir, "techfile_ed25519_private.pem");
    const pubPath = path.join(keysDir, "techfile_ed25519_public.pem");
    const privPem = await fsp.readFile(privPath, "utf-8");
    const pubPem = await fsp.readFile(pubPath, "utf-8");
    assert.ok(privPem.includes("BEGIN PRIVATE KEY"));
    assert.ok(pubPem.includes("BEGIN PUBLIC KEY"));

    // Generate signed packet using env_configured key
    process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM = privPem;
    process.env.TECHFILE_SIGNING_PUBLIC_KEY_PEM = pubPem;
    const outDir = path.join(tmpDir, "out");
    await runCli([
      "generate",
      "-i",
      "samples/sample_traces.jsonl",
      "-o",
      outDir,
      "--format",
      "json",
      "--sign",
    ]);
    const files = await fsp.readdir(outDir);
    const jsonPath = path.join(outDir, files.find((f) => f.endsWith("_technical_file.json"))!);
    const sigPath = path.join(outDir, files.find((f) => f.endsWith("_signature.json"))!);
    const sigEnv = JSON.parse(await fsp.readFile(sigPath, "utf-8"));
    assert.equal(sigEnv.key_source, "env_configured");

    // verify passes on untampered files
    process.exitCode = 0;
    await runCli(["verify", jsonPath, sigPath]);
    assert.equal(process.exitCode, 0);

    // verify flags tampered signature
    const tamperedSigPath = path.join(tmpDir, "bad_sig.json");
    await fsp.writeFile(
      tamperedSigPath,
      JSON.stringify({ ...sigEnv, manifest_root_hash: "0".repeat(64) }),
      "utf-8"
    );
    process.exitCode = 0;
    await runCli(["verify", jsonPath, tamperedSigPath]);
    assert.equal(process.exitCode, 1);
    process.exitCode = 0;

    // openapi export
    const specPath = path.join(tmpDir, "openapi.json");
    await runCli(["openapi", "-o", specPath]);
    const spec = JSON.parse(await fsp.readFile(specPath, "utf-8"));
    assert.equal(spec.openapi, "3.1.0");
    assert.ok(spec.components?.schemas?.DetachedSignatureEnvelope);
    assert.ok(spec.paths["/signing/public-key"]);
  } finally {
    process.exitCode = prevExit ?? 0;
    if (prevPriv === undefined) delete process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM;
    else process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM = prevPriv;
    if (prevPub === undefined) delete process.env.TECHFILE_SIGNING_PUBLIC_KEY_PEM;
    else process.env.TECHFILE_SIGNING_PUBLIC_KEY_PEM = prevPub;
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});
