import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import { TraceParser } from "../src/techfile/parser";
import { TechnicalFileGenerator } from "../src/techfile/generator";
import { buildInitialRiskRegister } from "../src/techfile/risk";
import { ReportBuilder } from "../src/techfile/report";
import { inspectPdfACompliance } from "../src/techfile/reports/pdfa";
import {
  buildSignablePayload,
  verifyEvidenceManifestSignature,
} from "../src/techfile/signing";
import {
  buildAwsSigV4Headers,
  getActiveSigningProviderStatus,
  signEvidenceManifestWithProvider,
} from "../src/techfile/kms";
import { createApp } from "../server";

async function buildSample() {
  const raw = await fs.readFile("samples/sample_traces.jsonl", "utf-8");
  const parser = new TraceParser();
  const { events } = parser.ingestText(raw, "sample_traces.jsonl");
  const gen = new TechnicalFileGenerator(
    "Cloud KMS Governance System",
    "3.1.0",
    "Cloud Dynasty Labs",
    "Phase I native Cloud KMS & ISO PDF/A-2b verification."
  );
  const tf = gen.generate(events, null, null, { redacted: true });
  const risks = buildInitialRiskRegister(events);
  return { events, tf, risks };
}

test("phasei: native GCP Cloud KMS exchanges RS256 service account JWT, signs canonical digest with ECDSA P-256, and verifies cleanly", async () => {
  const { tf } = await buildSample();
  const packet = tf.evidence_packet!;
  const canonicalPayload = buildSignablePayload(packet);
  const expectedDigestB64 = crypto
    .createHash("sha256")
    .update(canonicalPayload, "utf-8")
    .digest("base64");

  // Generate real service account RSA key + Cloud KMS ECDSA P-256 keypair
  const saKeys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kmsEcKeys = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const kmsPubPem = kmsEcKeys.publicKey.export({ type: "spki", format: "pem" }).toString();
  const saJson = JSON.stringify({
    client_email: "techfile-signer@example-project.iam.gserviceaccount.com",
    private_key: saKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    token_uri: "https://oauth2.googleapis.com/token",
  });
  const keyVersion =
    "projects/example-project/locations/europe-west3/keyRings/ai-act/cryptoKeys/manifest-signer/cryptoKeyVersions/1";

  let oauthJwtVerified = false;
  const envelope = await signEvidenceManifestWithProvider(packet, {
    provider: "gcp",
    gcpKeyVersion: keyVersion,
    gcpServiceAccountJson: saJson,
    fetchImpl: async (url, init) => {
      const target = String(url);
      if (target === "https://oauth2.googleapis.com/token") {
        const params = new URLSearchParams(String(init?.body ?? ""));
        const assertion = params.get("assertion") ?? "";
        const [hdr, claims, sig] = assertion.split(".");
        oauthJwtVerified = crypto.verify(
          "RSA-SHA256",
          Buffer.from(`${hdr}.${claims}`, "utf-8"),
          saKeys.publicKey,
          Buffer.from(sig, "base64url")
        );
        return new Response(JSON.stringify({ access_token: "ya29.test-gcp-token" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (target === `https://cloudkms.googleapis.com/v1/${keyVersion}/publicKey`) {
        assert.equal(
          (init?.headers as Record<string, string>).Authorization,
          "Bearer ya29.test-gcp-token"
        );
        return new Response(
          JSON.stringify({ pem: kmsPubPem, algorithm: "EC_SIGN_P256_SHA256" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (target === `https://cloudkms.googleapis.com/v1/${keyVersion}:asymmetricSign`) {
        const parsed = JSON.parse(String(init?.body ?? "{}")) as {
          digest?: { sha256?: string };
        };
        assert.equal(parsed.digest?.sha256, expectedDigestB64);
        const derSig = crypto.sign("sha256", Buffer.from(canonicalPayload, "utf-8"), kmsEcKeys.privateKey);
        return new Response(JSON.stringify({ signature: derSig.toString("base64") }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected GCP URL: ${target}`);
    },
  });

  assert.equal(oauthJwtVerified, true);
  assert.equal(envelope.algorithm, "ecdsa-p256-sha256");
  assert.equal(envelope.key_source, "external_kms");
  assert.equal(envelope.kms_provider, "gcp_cloud_kms");
  assert.equal(envelope.kms_algorithm, "EC_SIGN_P256_SHA256");

  const verification = verifyEvidenceManifestSignature(packet, envelope);
  assert.equal(verification.valid, true);
  assert.equal(verification.signature_verified, true);
  assert.equal(verification.algorithm, "ecdsa-p256-sha256");

  // Tampering with packet manifest rejects verification
  const tampered = { ...packet, manifest_root_hash: "0".repeat(64) };
  const badVerify = verifyEvidenceManifestSignature(tampered, envelope);
  assert.equal(badVerify.valid, false);
});

test("phasei: native AWS KMS computes valid SigV4 headers, signs RSA-PSS digest, and verifies cleanly", async () => {
  const { tf } = await buildSample();
  const packet = tf.evidence_packet!;
  const canonicalPayload = buildSignablePayload(packet);
  const expectedDigestB64 = crypto
    .createHash("sha256")
    .update(canonicalPayload, "utf-8")
    .digest("base64");

  const sigHeaders = buildAwsSigV4Headers({
    method: "POST",
    host: "kms.eu-central-1.amazonaws.com",
    region: "eu-central-1",
    service: "kms",
    target: "TrentService.Sign",
    body: '{"KeyId":"alias/ai-act"}',
    accessKeyId: "AKIAIOSFODNN7EXAMPLE",
    secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    sessionToken: "FwoGZXIvYXdzTestToken",
    now: new Date("2026-12-29T12:00:00.000Z"),
  });
  assert.match(
    sigHeaders.Authorization,
    /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20261229\/eu-central-1\/kms\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=[0-9a-f]{64}$/
  );
  assert.equal(sigHeaders["X-Amz-Date"], "20261229T120000Z");

  const rsaKeys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const spkiDerB64 = rsaKeys.publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const awsKeyArn = "arn:aws:kms:eu-central-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";

  const envelope = await signEvidenceManifestWithProvider(packet, {
    provider: "aws",
    awsKeyId: awsKeyArn,
    awsRegion: "eu-central-1",
    awsAccessKeyId: "AKIAIOSFODNN7EXAMPLE",
    awsSecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    fetchImpl: async (url, init) => {
      assert.equal(String(url), "https://kms.eu-central-1.amazonaws.com/");
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      assert.match(hdrs.Authorization ?? "", /^AWS4-HMAC-SHA256 Credential=/);
      const target = hdrs["X-Amz-Target"];
      if (target === "TrentService.GetPublicKey") {
        return new Response(
          JSON.stringify({
            KeyId: awsKeyArn,
            PublicKey: spkiDerB64,
            SigningAlgorithms: ["RSASSA_PSS_SHA_256"],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (target === "TrentService.Sign") {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          Message?: string;
          MessageType?: string;
          SigningAlgorithm?: string;
        };
        assert.equal(body.MessageType, "DIGEST");
        assert.equal(body.SigningAlgorithm, "RSASSA_PSS_SHA_256");
        assert.equal(body.Message, expectedDigestB64);
        const rsaSig = crypto.sign(
          "sha256",
          Buffer.from(canonicalPayload, "utf-8"),
          {
            key: rsaKeys.privateKey,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
          }
        );
        return new Response(
          JSON.stringify({ KeyId: awsKeyArn, Signature: rsaSig.toString("base64") }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new Error(`Unexpected AWS target: ${target}`);
    },
  });

  assert.equal(envelope.algorithm, "rsa-pss-sha256");
  assert.equal(envelope.key_source, "external_kms");
  assert.equal(envelope.kms_provider, "aws_kms");
  assert.equal(envelope.kms_algorithm, "RSASSA_PSS_SHA_256");

  const verification = verifyEvidenceManifestSignature(packet, envelope);
  assert.equal(verification.valid, true);
  assert.equal(verification.signature_verified, true);
});

test("phasei: strict ISO 19005-2 PDF/A-2b embeds sRGB ICC OutputIntent, subsetted TrueType fonts, XMP, and zero Standard 14 fonts", async () => {
  const { tf, risks } = await buildSample();
  const rb = new ReportBuilder(tf, {
    risks,
    oversightNotes: { "EV-001": "Verified under Phase I archival test" },
  });
  const pdfaBuf = await rb.toPdfABuffer();
  const inspection = inspectPdfACompliance(pdfaBuf);

  assert.equal(inspection.pdf_version_1_7, true);
  assert.equal(inspection.xmp_pdfaid_part_2, true);
  assert.equal(inspection.xmp_pdfaid_conformance_b, true);
  assert.equal(inspection.has_output_intent, true);
  assert.equal(inspection.has_gts_pdfa1, true);
  assert.equal(inspection.has_srgb_icc_name, true);
  assert.equal(inspection.has_embedded_truetype_fonts, true);
  assert.equal(inspection.no_unembedded_standard14_fonts, true);
  assert.equal(inspection.no_transparency_smask, true);
  assert.equal(inspection.has_trailer_id, true);
  assert.equal(inspection.compliant, true);
});

test("phasei: /api/v1/sign fails closed (503) when Cloud KMS provider is misconfigured", async () => {
  const prevProvider = process.env.TECHFILE_KMS_PROVIDER;
  const prevGcpKey = process.env.TECHFILE_GCP_KMS_KEY_VERSION;
  const prevGcpToken = process.env.TECHFILE_GCP_ACCESS_TOKEN;
  process.env.TECHFILE_KMS_PROVIDER = "gcp";
  process.env.TECHFILE_GCP_KMS_KEY_VERSION =
    "projects/p1/locations/global/keyRings/r1/cryptoKeys/k1/cryptoKeyVersions/1";
  delete process.env.TECHFILE_GCP_ACCESS_TOKEN;

  const status = getActiveSigningProviderStatus();
  assert.equal(status.provider, "gcp_cloud_kms");
  assert.equal(status.configured_externally, false);

  const app = await createApp({ isProduction: true, rateLimitMax: 200 });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");

  try {
    const { tf } = await buildSample();
    const res = await fetch(`http://127.0.0.1:${addr.port}/api/v1/sign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ evidencePacket: tf.evidence_packet }),
    });
    assert.equal(res.status, 503);
    const body = (await res.json()) as { error?: string };
    assert.match(body.error ?? "", /credentials/i);
  } finally {
    if (prevProvider === undefined) delete process.env.TECHFILE_KMS_PROVIDER;
    else process.env.TECHFILE_KMS_PROVIDER = prevProvider;
    if (prevGcpKey === undefined) delete process.env.TECHFILE_GCP_KMS_KEY_VERSION;
    else process.env.TECHFILE_GCP_KMS_KEY_VERSION = prevGcpKey;
    if (prevGcpToken === undefined) delete process.env.TECHFILE_GCP_ACCESS_TOKEN;
    else process.env.TECHFILE_GCP_ACCESS_TOKEN = prevGcpToken;
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
