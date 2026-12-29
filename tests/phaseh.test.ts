import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import { TraceParser } from "../src/techfile/parser";
import { TechnicalFileGenerator } from "../src/techfile/generator";
import { buildInitialRiskRegister } from "../src/techfile/risk";
import { ReportBuilder } from "../src/techfile/report";
import {
  signEvidenceManifestWithProvider,
  validateExternalHttpsUrl,
} from "../src/techfile/kms";
import {
  MemoryRateLimitStore,
  RedisRestRateLimitStore,
} from "../src/techfile/rateLimiter";
import { parseOtlpJsonToEvents, verifyWebhookRequestAuth } from "../src/techfile/connectors";
import { ExportJobQueue } from "../src/techfile/jobQueue";
import { createApp } from "../server";

async function buildSample() {
  const raw = await fs.readFile("samples/sample_traces.jsonl", "utf-8");
  const parser = new TraceParser();
  const { events } = parser.ingestText(raw, "sample_traces.jsonl");
  const gen = new TechnicalFileGenerator(
    "Enterprise AI System",
    "3.0.0",
    "Cloud Dynasty Labs",
    "Phase H verification."
  );
  const tf = gen.generate(events, null, null, { redacted: true });
  const risks = buildInitialRiskRegister(events);
  return { events, tf, risks };
}

test("phaseh: external HTTPS URL guard blocks HTTP, credentials, loopback, and private/metadata IPs", () => {
  assert.equal(validateExternalHttpsUrl("http://example.com/sign").ok, false);
  assert.equal(validateExternalHttpsUrl("https://user:pass@example.com/sign").ok, false);
  assert.equal(validateExternalHttpsUrl("https://localhost/sign").ok, false);
  assert.equal(validateExternalHttpsUrl("https://127.0.0.1/sign").ok, false);
  assert.equal(validateExternalHttpsUrl("https://169.254.169.254/latest").ok, false);
  assert.equal(validateExternalHttpsUrl("https://10.0.0.5/sign").ok, false);
  assert.equal(validateExternalHttpsUrl("https://192.168.1.1/sign").ok, false);
  assert.equal(validateExternalHttpsUrl("https://kms.example.org/v1/sign").ok, true);
});

test("phaseh: pluggable KMS webhook signer sends digest-only payload with HMAC auth", async () => {
  const { tf } = await buildSample();
  let capturedHeaders: Record<string, string> = {};
  let capturedBody = "";

  const env = await signEvidenceManifestWithProvider(tf.evidence_packet!, {
    kmsUrl: "https://kms.example.org/sign",
    kmsAuthToken: "test-kms-token",
    kmsKeyId: "kms-prod-1",
    fetchImpl: async (_url, init) => {
      capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
      capturedBody = String(init?.body ?? "");
      return new Response(
        JSON.stringify({
          algorithm: "ed25519",
          key_id: "kms-prod-1",
          provider: "mock_kms_adapter",
          signature_base64: Buffer.from("fake-sig").toString("base64"),
          public_key_pem: "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    },
  });

  assert.equal(env.key_source, "external_kms");
  assert.equal(env.kms_provider, "mock_kms_adapter");
  assert.ok(capturedHeaders["X-Techfile-Signature"]?.startsWith("sha256="));
  const parsed = JSON.parse(capturedBody);
  assert.ok(parsed.payload_digest_sha256);
  assert.equal(parsed.items, undefined, "Digest-only payload should not transmit raw evidence items");
});

test("phaseh: RedisRestRateLimitStore pipelines INCR/EXPIRE and falls back cleanly on error", async () => {
  const mem = new MemoryRateLimitStore();
  assert.equal((await mem.check("ip1", 2, 60_000)).allowed, true);
  assert.equal((await mem.check("ip1", 2, 60_000)).allowed, true);
  assert.equal((await mem.check("ip1", 2, 60_000)).allowed, false);

  let callCount = 0;
  const redisStore = new RedisRestRateLimitStore("https://redis.example.org", "tok", {
    fetchImpl: async () => {
      callCount += 1;
      return new Response(JSON.stringify([{ result: callCount }, { result: 1 }]), { status: 200 });
    },
  });
  assert.equal((await redisStore.check("ip2", 2, 60_000)).allowed, true);
  assert.equal((await redisStore.check("ip2", 2, 60_000)).allowed, true);
  assert.equal((await redisStore.check("ip2", 2, 60_000)).allowed, false);

  const failingRedis = new RedisRestRateLimitStore("https://redis.example.org", "tok", {
    fetchImpl: async () => {
      throw new Error("network down");
    },
  });
  assert.equal((await failingRedis.check("ip3", 1, 60_000)).allowed, true);
  assert.equal((await failingRedis.check("ip3", 1, 60_000)).allowed, false);
});

test("phaseh: OTLP/JSON parser and fail-closed webhook auth verifier work accurately", () => {
  const rawBody = JSON.stringify({ resourceLogs: [] });
  const unconfigured = verifyWebhookRequestAuth({
    rawBody,
    configuredSecret: "",
  });
  assert.equal(unconfigured.authorized, false);
  assert.equal(unconfigured.status, 503);

  const secret = "whsec-unit-test";
  const goodHmac = `sha256=${crypto.createHmac("sha256", secret).update(rawBody).digest("hex")}`;
  assert.equal(
    verifyWebhookRequestAuth({
      rawBody,
      signatureHeader: goodHmac,
      configuredSecret: secret,
    }).authorized,
    true
  );
  assert.equal(
    verifyWebhookRequestAuth({
      rawBody,
      authorizationHeader: `Bearer ${secret}`,
      configuredSecret: secret,
    }).authorized,
    true
  );
  assert.equal(
    verifyWebhookRequestAuth({
      rawBody,
      authorizationHeader: "Bearer wrong",
      configuredSecret: secret,
    }).status,
    401
  );

  const parsed = parseOtlpJsonToEvents({
    resourceLogs: [
      {
        resource: { attributes: [{ key: "service.version", value: { stringValue: "2.4.0" } }] },
        scopeLogs: [
          {
            logRecords: [
              {
                timeUnixNano: "1766970000000000000",
                severityText: "ERROR",
                body: { stringValue: "Guardrail blocked unsafe output" },
                attributes: [
                  { key: "ai.risk_flag", value: { boolValue: true } },
                  { key: "enduser.id", value: { stringValue: "alice@example.com" } },
                ],
              },
            ],
          },
        ],
      },
    ],
    resourceSpans: [
      {
        scopeSpans: [
          {
            spans: [
              {
                name: "llm.completion",
                startTimeUnixNano: "1766970001000000000",
                endTimeUnixNano: "1766970001250000000",
                status: { code: 1 },
                attributes: [{ key: "gen_ai.request.model", value: { stringValue: "model-v2" } }],
              },
            ],
          },
        ],
      },
    ],
  });
  assert.equal(parsed.events.length, 2);
  assert.equal(parsed.events[0].risk_flag, true);
  assert.equal(parsed.events[0].model_version, "2.4.0");
  assert.notEqual(parsed.events[0].user_id, "alice@example.com");
  assert.equal(parsed.events[1].metrics.latency_ms, 250);
});

test("phaseh: archival PDF/A-2b profile embeds XMP pdfaid metadata and async ExportJobQueue completes", async () => {
  const { tf, risks } = await buildSample();
  const rb = new ReportBuilder(tf, { risks });
  const pdfaBuf = await rb.toPdfABuffer();
  assert.equal(pdfaBuf.subarray(0, 5).toString("ascii"), "%PDF-");
  const text = pdfaBuf.toString("latin1");
  assert.ok(text.includes("pdfaid:part"), "PDF/A export should embed XMP pdfaid:part");
  assert.ok(text.includes("pdfaid:conformance"), "PDF/A export should embed XMP pdfaid:conformance");

  const queue = new ExportJobQueue();
  const job = queue.enqueue("pdfa", async () => ({
    buffer: pdfaBuf,
    filename: "sample_pdfa2b.pdf",
    contentType: "application/pdf",
  }));
  for (let i = 0; i < 40; i += 1) {
    if (queue.getInfo(job.job_id)?.status === "completed") break;
    await new Promise((r) => setTimeout(r, 20));
  }
  const artifact = queue.getArtifact(job.job_id);
  assert.equal(artifact?.status, "completed");
  assert.equal(artifact?.buffer?.length, pdfaBuf.length);
});

test("phaseh: /api/v1/enterprise/status, fail-closed webhooks, pdfa export, and async jobs work live", async () => {
  const prevSecret = process.env.TECHFILE_WEBHOOK_SECRET;
  delete process.env.TECHFILE_WEBHOOK_SECRET;

  const app = await createApp({ isProduction: true, rateLimitMax: 200 });
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

  try {
    const { tf, risks } = await buildSample();

    const statusRes = await fetch(`${baseUrl}/api/v1/enterprise/status`);
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.rate_limiter.mode, "memory");
    assert.equal(statusJson.webhooks.secret_configured, false);

    // Unconfigured webhook fails closed with 503
    const wh503 = await fetch(`${baseUrl}/api/v1/ingest-otel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ resourceLogs: [] }),
    });
    assert.equal(wh503.status, 503);

    // Configured secret accepts HMAC-signed OTLP payload
    process.env.TECHFILE_WEBHOOK_SECRET = "whsec-live-test";
    const otlpBody = JSON.stringify({
      resourceLogs: [
        {
          scopeLogs: [
            {
              logRecords: [
                {
                  timeUnixNano: "1766970000000000000",
                  severityText: "INFO",
                  body: { stringValue: "Inference OK" },
                },
              ],
            },
          ],
        },
      ],
    });
    const sig = `sha256=${crypto
      .createHmac("sha256", "whsec-live-test")
      .update(otlpBody)
      .digest("hex")}`;
    const wh200 = await fetch(`${baseUrl}/api/v1/ingest-otel`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Techfile-Signature": sig,
      },
      body: otlpBody,
    });
    assert.equal(wh200.status, 200);
    const whJson = await wh200.json();
    assert.equal(whJson.connector_meta.auth_method, "hmac_sha256");
    assert.equal(whJson.events.length, 1);

    // Async background export job for pdfa
    const enqRes = await fetch(`${baseUrl}/api/v1/jobs/export/pdfa`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ technicalFile: tf, risks, oversightNotes: {} }),
    });
    assert.equal(enqRes.status, 202);
    const enq = await enqRes.json();

    let completed = false;
    for (let i = 0; i < 40; i += 1) {
      const jr = await (await fetch(`${baseUrl}${enq.status_url}`)).json();
      if (jr.status === "completed") {
        completed = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(completed, true);

    const dl = await fetch(`${baseUrl}${enq.download_url}`);
    assert.equal(dl.status, 200);
    assert.equal(dl.headers.get("content-type"), "application/pdf");
    const dlBuf = Buffer.from(await dl.arrayBuffer());
    assert.equal(dlBuf.subarray(0, 5).toString("ascii"), "%PDF-");
  } finally {
    if (prevSecret === undefined) delete process.env.TECHFILE_WEBHOOK_SECRET;
    else process.env.TECHFILE_WEBHOOK_SECRET = prevSecret;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
