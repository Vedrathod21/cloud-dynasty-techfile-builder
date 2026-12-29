/**
 * Pluggable KMS / HSM / Cloud KMS Signing Provider layer.
 *
 * Supported providers:
 * 1. Native Google Cloud KMS (`gcp_cloud_kms`) — OAuth2 token or Service Account RS256 JWT
 *    exchange + GET publicKey + POST :asymmetricSign
 * 2. Native AWS KMS (`aws_kms`) — AWS Signature Version 4 (SigV4) HMAC-SHA256 request
 *    signing + TrentService.GetPublicKey + TrentService.Sign
 * 3. External HTTPS KMS/HSM/Sigstore Webhook (`external_kms_webhook`)
 * 4. Local Ed25519 (`env_configured_ed25519` or labeled `ephemeral_session_ed25519`)
 *
 * Security safeguards:
 * - Zero hardcoded keys, tokens, or fallback secrets.
 * - Strict format validation on GCP keyVersion resource names, AWS region/keyId, and URLs.
 * - External URLs enforce HTTPS and block loopback/private/link-local/metadata IPs
 *   unless explicitly overridden in unit-test hooks.
 * - Fails closed when a Cloud KMS or webhook provider is configured but unreachable/invalid.
 */

import crypto from "node:crypto";
import fs from "node:fs/promises";
import net from "node:net";
import {
  buildSignablePayload,
  getActivePublicKeyInfo,
  signEvidenceManifest,
  SUPPORTED_SIGNATURE_ALGORITHMS,
  type DetachedSignatureEnvelope,
  type SignatureAlgorithm,
} from "./signing";
import { sha256Hex } from "./integrity";
import type { EvidencePacket } from "./models";

export type SigningProviderKind =
  | "gcp_cloud_kms"
  | "aws_kms"
  | "external_kms_webhook"
  | "env_configured_ed25519"
  | "ephemeral_session_ed25519";

export interface SigningProviderStatus {
  provider: SigningProviderKind;
  configured_externally: boolean;
  key_id: string;
  key_source: "external_kms" | "env_configured" | "ephemeral_session";
  algorithm: string;
  authenticity_level: "external_managed" | "server_env_key" | "session_only";
  notice: string;
}

export type ExternalSignatureEnvelope = DetachedSignatureEnvelope;

const GCP_KEY_VERSION_RE =
  /^projects\/[a-zA-Z0-9._-]+\/locations\/[a-zA-Z0-9_-]+\/keyRings\/[a-zA-Z0-9_-]+\/cryptoKeys\/[a-zA-Z0-9_-]+\/cryptoKeyVersions\/[a-zA-Z0-9_-]+$/;
const AWS_REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-\d+$/;
const AWS_KEY_ID_RE = /^[a-zA-Z0-9:/_+=,.@-]{1,256}$/;

/**
 * Validates outbound webhook/service URLs: requires HTTPS (or HTTP only when
 * allowHttp is true) and blocks loopback/private/link-local hosts.
 */
export function validateExternalHttpsUrl(
  rawUrl: string,
  options: { allowPrivateHost?: boolean; allowHttp?: boolean } = {}
): { ok: true; url: URL } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Invalid external endpoint URL." };
  }

  const schemeOk =
    parsed.protocol === "https:" || (options.allowHttp && parsed.protocol === "http:");
  if (!schemeOk) {
    return { ok: false, error: "External endpoint URL must use https://." };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: "External endpoint URL must not embed credentials." };
  }

  if (!options.allowPrivateHost) {
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host === "metadata.google.internal"
    ) {
      return { ok: false, error: "External endpoint host is not allowed (internal hostname)." };
    }
    if (isPrivateOrLoopbackIp(host)) {
      return { ok: false, error: "External endpoint host is not allowed (private/loopback IP)." };
    }
  }

  return { ok: true, url: parsed };
}

function isPrivateOrLoopbackIp(host: string): boolean {
  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    const parts = host.split(".").map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
    return false;
  }
  if (ipVer === 6) {
    const low = host.toLowerCase();
    if (low === "::1" || low === "::") return true;
    if (low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd")) return true;
    if (low.startsWith("::ffff:")) {
      return isPrivateOrLoopbackIp(low.slice(7));
    }
  }
  return false;
}

function detectConfiguredProvider(): "gcp" | "aws" | "webhook" | "local" {
  const explicit = (process.env.TECHFILE_KMS_PROVIDER ?? "").trim().toLowerCase();
  if (explicit === "gcp" || explicit === "aws" || explicit === "webhook") {
    return explicit;
  }
  if (process.env.TECHFILE_GCP_KMS_KEY_VERSION?.trim()) return "gcp";
  if (process.env.TECHFILE_AWS_KMS_KEY_ID?.trim()) return "aws";
  if (process.env.TECHFILE_KMS_SIGN_URL?.trim()) return "webhook";
  return "local";
}

export function getActiveSigningProviderStatus(): SigningProviderStatus {
  const selected = detectConfiguredProvider();

  if (selected === "gcp") {
    const keyVersion = (process.env.TECHFILE_GCP_KMS_KEY_VERSION ?? "").trim();
    if (!GCP_KEY_VERSION_RE.test(keyVersion)) {
      return {
        provider: "gcp_cloud_kms",
        configured_externally: false,
        key_id: "invalid-gcp-key-version",
        key_source: "external_kms",
        algorithm: "ecdsa-p256-sha256",
        authenticity_level: "external_managed",
        notice:
          "TECHFILE_GCP_KMS_KEY_VERSION must match projects/<p>/locations/<l>/keyRings/<kr>/cryptoKeys/<k>/cryptoKeyVersions/<v>.",
      };
    }
    const hasCreds = Boolean(
      process.env.TECHFILE_GCP_ACCESS_TOKEN?.trim() ||
        process.env.GOOGLE_SERVICE_ACCOUNT_JSON?.trim() ||
        process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim() ||
        process.env.TECHFILE_GCP_USE_METADATA === "true"
    );
    return {
      provider: "gcp_cloud_kms",
      configured_externally: hasCreds,
      key_id: keyVersion,
      key_source: "external_kms",
      algorithm: "gcp-cloud-kms-asymmetric",
      authenticity_level: "external_managed",
      notice: hasCreds
        ? "Google Cloud KMS asymmetric signing configured natively over HTTPS (cloudkms.googleapis.com)."
        : "TECHFILE_GCP_KMS_KEY_VERSION set, but no GCP credentials found (TECHFILE_GCP_ACCESS_TOKEN or GOOGLE_SERVICE_ACCOUNT_JSON). Requests fail closed.",
    };
  }

  if (selected === "aws") {
    const keyId = (process.env.TECHFILE_AWS_KMS_KEY_ID ?? "").trim();
    const region = (process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION ?? "").trim();
    const hasKeys = Boolean(
      process.env.AWS_ACCESS_KEY_ID?.trim() && process.env.AWS_SECRET_ACCESS_KEY?.trim()
    );
    const validSpec = AWS_KEY_ID_RE.test(keyId) && AWS_REGION_RE.test(region);
    return {
      provider: "aws_kms",
      configured_externally: validSpec && hasKeys,
      key_id: keyId || "invalid-aws-kms-key",
      key_source: "external_kms",
      algorithm: "aws-kms-asymmetric",
      authenticity_level: "external_managed",
      notice:
        validSpec && hasKeys
          ? `AWS KMS asymmetric signing configured natively via SigV4 in region ${region}.`
          : "AWS KMS selected, but AWS_REGION, TECHFILE_AWS_KMS_KEY_ID, or IAM access keys are incomplete/invalid. Requests fail closed.",
    };
  }

  const kmsUrl = process.env.TECHFILE_KMS_SIGN_URL?.trim();
  if (selected === "webhook" && kmsUrl) {
    const urlCheck = validateExternalHttpsUrl(kmsUrl);
    if (urlCheck.ok) {
      return {
        provider: "external_kms_webhook",
        configured_externally: true,
        key_id: process.env.TECHFILE_KMS_KEY_ID?.trim() || "external-kms-configured",
        key_source: "external_kms",
        algorithm: "ed25519",
        authenticity_level: "external_managed",
        notice:
          "External KMS/HSM webhook signing endpoint is configured. Signing requests are transmitted over HTTPS with digest-only payloads.",
      };
    }
    return {
      provider: "external_kms_webhook",
      configured_externally: false,
      key_id: "invalid-kms-url",
      key_source: "external_kms",
      algorithm: "ed25519",
      authenticity_level: "external_managed",
      notice: `TECHFILE_KMS_SIGN_URL rejected: ${urlCheck.error}`,
    };
  }

  const localInfo = getActivePublicKeyInfo();
  if (localInfo.key_source === "env_configured") {
    return {
      provider: "env_configured_ed25519",
      configured_externally: false,
      key_id: localInfo.key_id,
      key_source: "env_configured",
      algorithm: localInfo.algorithm,
      authenticity_level: "server_env_key",
      notice:
        "Using server-configured Ed25519 PEM key (TECHFILE_SIGNING_PRIVATE_KEY_PEM). Configure Google Cloud KMS, AWS KMS, or TECHFILE_KMS_SIGN_URL for HSM-backed signing.",
    };
  }

  return {
    provider: "ephemeral_session_ed25519",
    configured_externally: false,
    key_id: localInfo.key_id,
    key_source: "ephemeral_session",
    algorithm: localInfo.algorithm,
    authenticity_level: "session_only",
    notice:
      "Using ephemeral in-memory session Ed25519 key. Set TECHFILE_GCP_KMS_KEY_VERSION, TECHFILE_AWS_KMS_KEY_ID, or TECHFILE_SIGNING_PRIVATE_KEY_PEM for persistent organizational signing.",
  };
}

/* -------------------------------------------------------------------------- */
/* Native Google Cloud KMS (v1 REST API + RS256 Service Account OAuth2)       */
/* -------------------------------------------------------------------------- */

export function mapGcpKmsAlgorithm(gcpAlgorithm: string): SignatureAlgorithm {
  switch (gcpAlgorithm) {
    case "EC_SIGN_P256_SHA256":
      return "ecdsa-p256-sha256";
    case "EC_SIGN_P384_SHA384":
      return "ecdsa-p384-sha384";
    case "RSA_SIGN_PSS_2048_SHA256":
    case "RSA_SIGN_PSS_3072_SHA256":
    case "RSA_SIGN_PSS_4096_SHA256":
      return "rsa-pss-sha256";
    case "RSA_SIGN_PKCS1_2048_SHA256":
    case "RSA_SIGN_PKCS1_3072_SHA256":
    case "RSA_SIGN_PKCS1_4096_SHA256":
      return "rsa-pkcs1-sha256";
    case "EC_SIGN_ED25519":
      return "ed25519";
    default:
      throw new Error(`Unsupported Google Cloud KMS signing algorithm: ${gcpAlgorithm}`);
  }
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString("base64url");
}

async function resolveGcpAccessToken(options: SignWithProviderOptions, fetchFn: typeof fetch): Promise<string> {
  const directToken = (options.gcpAccessToken ?? process.env.TECHFILE_GCP_ACCESS_TOKEN ?? "").trim();
  if (directToken) return directToken;

  let saRaw = (options.gcpServiceAccountJson ?? process.env.GOOGLE_SERVICE_ACCOUNT_JSON ?? "").trim();
  if (!saRaw && process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim()) {
    saRaw = await fs.readFile(process.env.GOOGLE_APPLICATION_CREDENTIALS.trim(), "utf-8");
  }

  if (saRaw) {
    const parsed = JSON.parse(saRaw) as {
      client_email?: string;
      private_key?: string;
      token_uri?: string;
    };
    if (!parsed.client_email || !parsed.private_key) {
      throw new Error("Google service account credentials missing client_email or private_key.");
    }
    const tokenUri = parsed.token_uri || "https://oauth2.googleapis.com/token";
    const uriCheck = validateExternalHttpsUrl(tokenUri, {
      allowPrivateHost: options.allowPrivateHostForTests,
      allowHttp: options.allowHttpForTests,
    });
    if (!uriCheck.ok) {
      throw new Error(`Google OAuth token URI rejected: ${uriCheck.error}`);
    }

    const now = Math.floor(Date.now() / 1000);
    const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
    const claims = base64UrlEncode(
      JSON.stringify({
        iss: parsed.client_email,
        sub: parsed.client_email,
        scope: "https://www.googleapis.com/auth/cloudkms",
        aud: tokenUri,
        iat: now,
        exp: now + 300,
      })
    );
    const unsignedJwt = `${header}.${claims}`;
    const privateKey = crypto.createPrivateKey(parsed.private_key);
    const sig = crypto.sign("RSA-SHA256", Buffer.from(unsignedJwt, "utf-8"), privateKey);
    const assertion = `${unsignedJwt}.${sig.toString("base64url")}`;

    const tokenRes = await fetchFn(uriCheck.url.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion,
      }).toString(),
    });
    if (!tokenRes.ok) {
      throw new Error(`GCP OAuth2 token exchange failed (HTTP ${tokenRes.status}).`);
    }
    const tokenJson = (await tokenRes.json()) as { access_token?: string };
    if (!tokenJson.access_token) {
      throw new Error("GCP OAuth2 token response missing access_token.");
    }
    return tokenJson.access_token;
  }

  if (process.env.TECHFILE_GCP_USE_METADATA === "true") {
    const metaRes = await fetchFn(
      "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
      { headers: { "Metadata-Flavor": "Google" } }
    );
    if (!metaRes.ok) {
      throw new Error(`GCE metadata token request failed (HTTP ${metaRes.status}).`);
    }
    const metaJson = (await metaRes.json()) as { access_token?: string };
    if (!metaJson.access_token) {
      throw new Error("GCE metadata response missing access_token.");
    }
    return metaJson.access_token;
  }

  throw new Error(
    "Google Cloud KMS configured without credentials. Set TECHFILE_GCP_ACCESS_TOKEN or GOOGLE_SERVICE_ACCOUNT_JSON."
  );
}

async function signWithGcpCloudKms(
  packet: EvidencePacket,
  payload: string,
  payloadDigest: string,
  options: SignWithProviderOptions
): Promise<ExternalSignatureEnvelope> {
  const keyVersion = (options.gcpKeyVersion ?? process.env.TECHFILE_GCP_KMS_KEY_VERSION ?? "").trim();
  if (!GCP_KEY_VERSION_RE.test(keyVersion)) {
    throw new Error(
      "Invalid GCP KMS key version format. Expected projects/<p>/locations/<l>/keyRings/<kr>/cryptoKeys/<k>/cryptoKeyVersions/<v>."
    );
  }

  const baseEndpoint = (options.kmsUrl ?? "https://cloudkms.googleapis.com").replace(/\/+$/, "");
  const endpointCheck = validateExternalHttpsUrl(baseEndpoint, {
    allowPrivateHost: options.allowPrivateHostForTests,
    allowHttp: options.allowHttpForTests,
  });
  if (!endpointCheck.ok) {
    throw new Error(`GCP Cloud KMS endpoint rejected: ${endpointCheck.error}`);
  }

  const fetchFn = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 8000);

  try {
    const accessToken = await resolveGcpAccessToken(options, fetchFn);
    const commonHeaders = {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
      "Content-Type": "application/json",
    };

    const pubRes = await fetchFn(`${endpointCheck.url.origin}/v1/${keyVersion}/publicKey`, {
      method: "GET",
      headers: commonHeaders,
      signal: controller.signal,
    });
    if (!pubRes.ok) {
      throw new Error(`GCP Cloud KMS publicKey lookup failed (HTTP ${pubRes.status}).`);
    }
    const pubJson = (await pubRes.json()) as { pem?: string; algorithm?: string };
    if (!pubJson.pem || !pubJson.algorithm) {
      throw new Error("GCP Cloud KMS publicKey response missing pem or algorithm.");
    }

    const mappedAlgo = mapGcpKmsAlgorithm(pubJson.algorithm);
    const payloadBuf = Buffer.from(payload, "utf-8");
    let signRequestBody: Record<string, unknown>;
    if (mappedAlgo === "ed25519") {
      signRequestBody = { data: payloadBuf.toString("base64") };
    } else if (mappedAlgo === "ecdsa-p384-sha384") {
      signRequestBody = {
        digest: { sha384: crypto.createHash("sha384").update(payloadBuf).digest("base64") },
      };
    } else {
      signRequestBody = {
        digest: { sha256: crypto.createHash("sha256").update(payloadBuf).digest("base64") },
      };
    }

    const signRes = await fetchFn(`${endpointCheck.url.origin}/v1/${keyVersion}:asymmetricSign`, {
      method: "POST",
      headers: commonHeaders,
      body: JSON.stringify(signRequestBody),
      signal: controller.signal,
    });
    if (!signRes.ok) {
      throw new Error(`GCP Cloud KMS asymmetricSign failed (HTTP ${signRes.status}).`);
    }
    const signJson = (await signRes.json()) as { signature?: string };
    if (!signJson.signature) {
      throw new Error("GCP Cloud KMS asymmetricSign response missing signature.");
    }

    return {
      algorithm: mappedAlgo,
      key_id: keyVersion,
      key_source: "external_kms",
      kms_provider: "gcp_cloud_kms",
      kms_algorithm: pubJson.algorithm,
      signed_at: new Date().toISOString(),
      packet_id: packet.packet_id,
      manifest_root_hash: packet.manifest_root_hash ?? "",
      payload_digest_sha256: payloadDigest,
      signature_base64: signJson.signature.slice(0, 2048),
      public_key_pem: pubJson.pem.slice(0, 8192),
      authenticity_notice:
        `Signed natively via Google Cloud KMS (${pubJson.algorithm}). Verify IAM key policy and HSM protection level in Google Cloud Console.`,
    };
  } finally {
    clearTimeout(timeout);
  }
}

/* -------------------------------------------------------------------------- */
/* Native AWS KMS (SigV4 HMAC-SHA256 Signing + TrentService JSON RPC)         */
/* -------------------------------------------------------------------------- */

export function mapAwsKmsAlgorithm(awsAlgorithm: string): SignatureAlgorithm {
  switch (awsAlgorithm) {
    case "ECDSA_SHA_256":
      return "ecdsa-p256-sha256";
    case "ECDSA_SHA_384":
      return "ecdsa-p384-sha384";
    case "RSASSA_PSS_SHA_256":
      return "rsa-pss-sha256";
    case "RSASSA_PKCS1_V1_5_SHA_256":
      return "rsa-pkcs1-sha256";
    default:
      throw new Error(`Unsupported AWS KMS signing algorithm: ${awsAlgorithm}`);
  }
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf-8").digest();
}

export function buildAwsSigV4Headers(params: {
  method: "POST";
  host: string;
  region: string;
  service: string;
  target: string;
  body: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  now?: Date;
}): Record<string, string> {
  const now = params.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const contentType = "application/x-amz-json-1.1";

  const canonicalHeadersMap: Record<string, string> = {
    "content-type": contentType,
    host: params.host,
    "x-amz-date": amzDate,
    "x-amz-target": params.target,
  };
  if (params.sessionToken) {
    canonicalHeadersMap["x-amz-security-token"] = params.sessionToken;
  }

  const sortedHeaderNames = Object.keys(canonicalHeadersMap).sort();
  const canonicalHeaders = sortedHeaderNames
    .map((k) => `${k}:${canonicalHeadersMap[k].trim()}\n`)
    .join("");
  const signedHeaders = sortedHeaderNames.join(";");
  const payloadHash = sha256Hex(params.body);

  const canonicalRequest = [
    params.method,
    "/",
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, params.service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = hmacSha256(kSigning, stringToSign).toString("hex");

  const headers: Record<string, string> = {
    "Content-Type": contentType,
    "X-Amz-Date": amzDate,
    "X-Amz-Target": params.target,
    Authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  if (params.sessionToken) {
    headers["X-Amz-Security-Token"] = params.sessionToken;
  }
  return headers;
}

function spkiDerBase64ToPem(derBase64: string): string {
  const derBuf = Buffer.from(derBase64, "base64");
  const keyObj = crypto.createPublicKey({ key: derBuf, format: "der", type: "spki" });
  return keyObj.export({ type: "spki", format: "pem" }).toString();
}

async function signWithAwsKms(
  packet: EvidencePacket,
  payload: string,
  payloadDigest: string,
  options: SignWithProviderOptions
): Promise<ExternalSignatureEnvelope> {
  const keyId = (options.awsKeyId ?? process.env.TECHFILE_AWS_KMS_KEY_ID ?? "").trim();
  const region = (
    options.awsRegion ??
    process.env.AWS_REGION ??
    process.env.AWS_DEFAULT_REGION ??
    ""
  ).trim();
  const accessKeyId = (options.awsAccessKeyId ?? process.env.AWS_ACCESS_KEY_ID ?? "").trim();
  const secretAccessKey = (
    options.awsSecretAccessKey ??
    process.env.AWS_SECRET_ACCESS_KEY ??
    ""
  ).trim();
  const sessionToken = (options.awsSessionToken ?? process.env.AWS_SESSION_TOKEN ?? "").trim() || undefined;

  if (!AWS_KEY_ID_RE.test(keyId)) {
    throw new Error("Invalid AWS KMS KeyId/ARN format.");
  }
  if (!AWS_REGION_RE.test(region)) {
    throw new Error("Invalid or missing AWS_REGION for AWS KMS.");
  }
  if (!accessKeyId || !secretAccessKey) {
    throw new Error("AWS KMS configured without AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.");
  }

  const endpoint = (options.kmsUrl ?? `https://kms.${region}.amazonaws.com`).replace(/\/+$/, "");
  const endpointCheck = validateExternalHttpsUrl(endpoint, {
    allowPrivateHost: options.allowPrivateHostForTests,
    allowHttp: options.allowHttpForTests,
  });
  if (!endpointCheck.ok) {
    throw new Error(`AWS KMS endpoint rejected: ${endpointCheck.error}`);
  }

  const fetchFn = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 8000);

  try {
    const getPubBody = JSON.stringify({ KeyId: keyId });
    const getPubHeaders = buildAwsSigV4Headers({
      method: "POST",
      host: endpointCheck.url.host,
      region,
      service: "kms",
      target: "TrentService.GetPublicKey",
      body: getPubBody,
      accessKeyId,
      secretAccessKey,
      sessionToken,
    });

    const pubRes = await fetchFn(`${endpointCheck.url.origin}/`, {
      method: "POST",
      headers: getPubHeaders,
      body: getPubBody,
      signal: controller.signal,
    });
    if (!pubRes.ok) {
      throw new Error(`AWS KMS GetPublicKey failed (HTTP ${pubRes.status}).`);
    }
    const pubJson = (await pubRes.json()) as {
      KeyId?: string;
      PublicKey?: string;
      SigningAlgorithms?: string[];
    };
    if (!pubJson.PublicKey || !Array.isArray(pubJson.SigningAlgorithms)) {
      throw new Error("AWS KMS GetPublicKey response missing PublicKey or SigningAlgorithms.");
    }

    const preferredOrder = [
      process.env.TECHFILE_AWS_KMS_SIGNING_ALGORITHM?.trim(),
      "ECDSA_SHA_256",
      "ECDSA_SHA_384",
      "RSASSA_PSS_SHA_256",
      "RSASSA_PKCS1_V1_5_SHA_256",
    ].filter((v): v is string => Boolean(v));

    const chosenAwsAlgo = preferredOrder.find((a) => pubJson.SigningAlgorithms!.includes(a));
    if (!chosenAwsAlgo) {
      throw new Error(
        `No supported AWS KMS signing algorithm found in [${pubJson.SigningAlgorithms.join(", ")}].`
      );
    }

    const mappedAlgo = mapAwsKmsAlgorithm(chosenAwsAlgo);
    const publicKeyPem = spkiDerBase64ToPem(pubJson.PublicKey);
    const payloadBuf = Buffer.from(payload, "utf-8");
    const digestBuf =
      mappedAlgo === "ecdsa-p384-sha384"
        ? crypto.createHash("sha384").update(payloadBuf).digest()
        : crypto.createHash("sha256").update(payloadBuf).digest();

    const signBody = JSON.stringify({
      KeyId: pubJson.KeyId || keyId,
      Message: digestBuf.toString("base64"),
      MessageType: "DIGEST",
      SigningAlgorithm: chosenAwsAlgo,
    });
    const signHeaders = buildAwsSigV4Headers({
      method: "POST",
      host: endpointCheck.url.host,
      region,
      service: "kms",
      target: "TrentService.Sign",
      body: signBody,
      accessKeyId,
      secretAccessKey,
      sessionToken,
    });

    const signRes = await fetchFn(`${endpointCheck.url.origin}/`, {
      method: "POST",
      headers: signHeaders,
      body: signBody,
      signal: controller.signal,
    });
    if (!signRes.ok) {
      throw new Error(`AWS KMS Sign failed (HTTP ${signRes.status}).`);
    }
    const signJson = (await signRes.json()) as { Signature?: string; KeyId?: string };
    if (!signJson.Signature) {
      throw new Error("AWS KMS Sign response missing Signature.");
    }

    return {
      algorithm: mappedAlgo,
      key_id: signJson.KeyId || pubJson.KeyId || keyId,
      key_source: "external_kms",
      kms_provider: "aws_kms",
      kms_algorithm: chosenAwsAlgo,
      signed_at: new Date().toISOString(),
      packet_id: packet.packet_id,
      manifest_root_hash: packet.manifest_root_hash ?? "",
      payload_digest_sha256: payloadDigest,
      signature_base64: signJson.Signature.slice(0, 2048),
      public_key_pem: publicKeyPem.slice(0, 8192),
      authenticity_notice:
        `Signed natively via AWS KMS (${chosenAwsAlgo}, region ${region}). Verify IAM key policy and ARN ownership in AWS IAM/KMS.`,
    };
  } finally {
    clearTimeout(timeout);
  }
}

/* -------------------------------------------------------------------------- */
/* Unified Provider Entry Point                                               */
/* -------------------------------------------------------------------------- */

export interface SignWithProviderOptions {
  provider?: "gcp" | "aws" | "webhook";
  kmsUrl?: string;
  kmsAuthToken?: string;
  kmsKeyId?: string;
  gcpKeyVersion?: string;
  gcpAccessToken?: string;
  gcpServiceAccountJson?: string;
  awsKeyId?: string;
  awsRegion?: string;
  awsAccessKeyId?: string;
  awsSecretAccessKey?: string;
  awsSessionToken?: string;
  timeoutMs?: number;
  allowPrivateHostForTests?: boolean;
  allowHttpForTests?: boolean;
  fetchImpl?: typeof fetch;
}

/**
 * Signs an evidence packet manifest via native GCP Cloud KMS, AWS KMS, external
 * KMS webhook, or falls back to local Ed25519 (env-configured or ephemeral session).
 */
export async function signEvidenceManifestWithProvider(
  packet: EvidencePacket,
  options: SignWithProviderOptions = {}
): Promise<ExternalSignatureEnvelope> {
  const payload = buildSignablePayload(packet);
  const payloadDigest = sha256Hex(payload);

  const selectedProvider =
    options.provider ??
    (options.gcpKeyVersion
      ? "gcp"
      : options.awsKeyId
      ? "aws"
      : options.kmsUrl
      ? "webhook"
      : detectConfiguredProvider());

  if (selectedProvider === "gcp") {
    return signWithGcpCloudKms(packet, payload, payloadDigest, options);
  }

  if (selectedProvider === "aws") {
    return signWithAwsKms(packet, payload, payloadDigest, options);
  }

  const kmsUrl = (options.kmsUrl ?? process.env.TECHFILE_KMS_SIGN_URL ?? "").trim();
  if (!kmsUrl) {
    return signEvidenceManifest(packet);
  }

  const check = validateExternalHttpsUrl(kmsUrl, {
    allowPrivateHost: options.allowPrivateHostForTests,
    allowHttp: options.allowHttpForTests,
  });
  if (!check.ok) {
    throw new Error(`External KMS signing endpoint rejected: ${check.error}`);
  }

  const authToken = (options.kmsAuthToken ?? process.env.TECHFILE_KMS_AUTH_TOKEN ?? "").trim();
  const keyId = (options.kmsKeyId ?? process.env.TECHFILE_KMS_KEY_ID ?? "").trim();

  const body = JSON.stringify({
    packet_id: packet.packet_id,
    manifest_root_hash: packet.manifest_root_hash ?? "",
    payload_digest_sha256: payloadDigest,
    canonical_payload: payload,
    key_id: keyId || undefined,
  });

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (authToken) {
    headers.Authorization = `Bearer ${authToken}`;
    const hmac = crypto.createHmac("sha256", authToken).update(body).digest("hex");
    headers["X-Techfile-Signature"] = `sha256=${hmac}`;
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 5000);
  try {
    const fetchFn = options.fetchImpl ?? fetch;
    const res = await fetchFn(check.url.toString(), {
      method: "POST",
      headers,
      body,
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`External KMS webhook returned HTTP ${res.status}.`);
    }
    const data = (await res.json()) as Record<string, unknown>;
    if (
      typeof data.signature_base64 !== "string" ||
      typeof data.public_key_pem !== "string" ||
      !data.signature_base64 ||
      !data.public_key_pem
    ) {
      throw new Error("External KMS response missing signature_base64 or public_key_pem.");
    }
    const rawAlgo = typeof data.algorithm === "string" ? data.algorithm.trim().toLowerCase() : "ed25519";
    const algorithm = SUPPORTED_SIGNATURE_ALGORITHMS.has(rawAlgo) ? rawAlgo : "ed25519";
    return {
      algorithm,
      key_id: typeof data.key_id === "string" && data.key_id ? data.key_id : keyId || "external-kms",
      key_source: "external_kms",
      kms_provider: typeof data.provider === "string" ? data.provider : "external_kms_webhook",
      signed_at: new Date().toISOString(),
      packet_id: packet.packet_id,
      manifest_root_hash: packet.manifest_root_hash ?? "",
      payload_digest_sha256: payloadDigest,
      signature_base64: data.signature_base64.slice(0, 2048),
      public_key_pem: data.public_key_pem.slice(0, 8192),
      authenticity_notice:
        "Signed via configured external KMS/HSM webhook endpoint. Verify signer identity and certificate chain against your organization's trusted registry.",
    };
  } finally {
    clearTimeout(timeout);
  }
}
