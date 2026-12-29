/**
 * Pluggable KMS / HSM / Sigstore Signing Provider layer.
 *
 * Security safeguards:
 * - Zero hardcoded keys, tokens, or fallback secrets.
 * - External KMS webhook signing (TECHFILE_KMS_SIGN_URL) enforces HTTPS and
 *   blocks loopback, private, and link-local addresses unless explicitly injected
 *   by a unit-test custom fetcher.
 * - Fails closed when external KMS is configured but unreachable/malformed.
 */

import crypto from "node:crypto";
import net from "node:net";
import { getActivePublicKeyInfo, signEvidenceManifest, type DetachedSignatureEnvelope } from "./signing";
import { sha256Hex } from "./integrity";
import type { EvidencePacket } from "./models";

export type SigningProviderKind =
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

export interface ExternalSignatureEnvelope
  extends Omit<DetachedSignatureEnvelope, "key_source" | "algorithm"> {
  algorithm: string;
  key_source: "external_kms" | "env_configured" | "ephemeral_session";
  kms_provider?: string;
}

/**
 * Validates outbound webhook/service URLs: requires HTTPS (or HTTP only when
 * allowInsecureForTests is true) and blocks loopback/private/link-local hosts.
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

export function getActiveSigningProviderStatus(): SigningProviderStatus {
  const kmsUrl = process.env.TECHFILE_KMS_SIGN_URL?.trim();
  if (kmsUrl) {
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
        "Using server-configured Ed25519 PEM key (TECHFILE_SIGNING_PRIVATE_KEY_PEM). Configure TECHFILE_KMS_SIGN_URL to delegate signing to Cloud KMS / HSM / Sigstore.",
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
      "Using ephemeral in-memory session Ed25519 key. Set TECHFILE_SIGNING_PRIVATE_KEY_PEM or TECHFILE_KMS_SIGN_URL for persistent organizational signing.",
  };
}

export interface SignWithProviderOptions {
  kmsUrl?: string;
  kmsAuthToken?: string;
  kmsKeyId?: string;
  timeoutMs?: number;
  allowPrivateHostForTests?: boolean;
  allowHttpForTests?: boolean;
  fetchImpl?: typeof fetch;
}

/**
 * Signs an evidence packet manifest via external KMS webhook when configured,
 * otherwise delegates to local Ed25519 (env-configured or labeled ephemeral session).
 */
export async function signEvidenceManifestWithProvider(
  packet: EvidencePacket,
  options: SignWithProviderOptions = {}
): Promise<ExternalSignatureEnvelope> {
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

  const localDigestPayload = JSON.stringify({
    packet_id: packet.packet_id,
    system_name: packet.system_name,
    system_version: packet.system_version,
    redacted: Boolean(packet.redacted),
    item_count: packet.items.length,
    manifest_root_hash: packet.manifest_root_hash ?? "",
  });
  const payloadDigest = sha256Hex(localDigestPayload);
  const authToken = (options.kmsAuthToken ?? process.env.TECHFILE_KMS_AUTH_TOKEN ?? "").trim();
  const keyId = (options.kmsKeyId ?? process.env.TECHFILE_KMS_KEY_ID ?? "").trim();

  const body = JSON.stringify({
    packet_id: packet.packet_id,
    manifest_root_hash: packet.manifest_root_hash ?? "",
    payload_digest_sha256: payloadDigest,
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
    return {
      algorithm: typeof data.algorithm === "string" ? data.algorithm : "ed25519",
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
