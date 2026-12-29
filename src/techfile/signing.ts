/**
 * Detached digital signature engine (Node.js built-in node:crypto).
 *
 * Clearly distinguishes:
 * - SHA-256 hashes/hash chains -> content integrity
 * - Detached asymmetric signatures -> issuer authenticity for the signed manifest
 *
 * Supported algorithms:
 * - Local / Webhook: ed25519
 * - Native Cloud KMS (GCP Cloud KMS / AWS KMS):
 *   ecdsa-p256-sha256, ecdsa-p384-sha384, rsa-pss-sha256, rsa-pkcs1-sha256, ed25519
 *
 * Key sourcing (zero hardcoded secrets):
 * - Native Cloud KMS (GCP / AWS) or HTTPS KMS webhook when configured
 * - Server env vars: TECHFILE_SIGNING_PRIVATE_KEY_PEM (+ optional PUBLIC_KEY_PEM / KEY_ID)
 * - Ephemeral in-memory Ed25519 key pair clearly flagged key_source: "ephemeral_session"
 */

import crypto from "node:crypto";
import { canonicalJson, sha256Hex } from "./integrity";
import type { EvidencePacket } from "./models";

export type SignatureAlgorithm =
  | "ed25519"
  | "ecdsa-p256-sha256"
  | "ecdsa-p384-sha384"
  | "rsa-pss-sha256"
  | "rsa-pkcs1-sha256";

export type KeySource = "external_kms" | "env_configured" | "ephemeral_session";

export const SUPPORTED_SIGNATURE_ALGORITHMS = new Set<string>([
  "ed25519",
  "ecdsa-p256-sha256",
  "ecdsa-p384-sha384",
  "rsa-pss-sha256",
  "rsa-pkcs1-sha256",
]);

export interface DetachedSignatureEnvelope {
  algorithm: SignatureAlgorithm | string;
  key_id: string;
  key_source: KeySource;
  kms_provider?: string;
  kms_algorithm?: string;
  signed_at: string;
  packet_id: string;
  manifest_root_hash: string;
  payload_digest_sha256: string;
  signature_base64: string;
  public_key_pem: string;
  authenticity_notice: string;
}

export interface SignatureVerificationResult {
  valid: boolean;
  algorithm: string;
  key_id: string;
  key_source: string;
  manifest_matches_packet: boolean;
  payload_digest_matches: boolean;
  signature_verified: boolean;
  reason?: string;
  authenticity_notice: string;
}

interface SigningKeyMaterial {
  privateKey: crypto.KeyObject;
  publicKeyPem: string;
  keyId: string;
  keySource: "env_configured" | "ephemeral_session";
}

let cachedSessionKey: SigningKeyMaterial | null = null;

function resolveSigningKey(): SigningKeyMaterial {
  const envPrivPem = process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM?.replace(/\\n/g, "\n").trim();
  if (envPrivPem) {
    const privateKey = crypto.createPrivateKey(envPrivPem);
    const publicKeyPem =
      process.env.TECHFILE_SIGNING_PUBLIC_KEY_PEM?.replace(/\\n/g, "\n").trim() ||
      crypto.createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString();
    const keyId =
      process.env.TECHFILE_SIGNING_KEY_ID?.trim() ||
      `env-${sha256Hex(publicKeyPem).slice(0, 12)}`;
    return {
      privateKey,
      publicKeyPem,
      keyId,
      keySource: "env_configured",
    };
  }

  if (!cachedSessionKey) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    cachedSessionKey = {
      privateKey,
      publicKeyPem,
      keyId: `session-${sha256Hex(publicKeyPem).slice(0, 12)}`,
      keySource: "ephemeral_session",
    };
  }

  return cachedSessionKey;
}

export function getActivePublicKeyInfo(): {
  algorithm: "ed25519";
  key_id: string;
  key_source: "env_configured" | "ephemeral_session";
  public_key_pem: string;
  fingerprint_sha256: string;
} {
  const mat = resolveSigningKey();
  return {
    algorithm: "ed25519",
    key_id: mat.keyId,
    key_source: mat.keySource,
    public_key_pem: mat.publicKeyPem,
    fingerprint_sha256: sha256Hex(mat.publicKeyPem),
  };
}

export function generateEd25519KeyPairPem(): {
  key_id: string;
  fingerprint_sha256: string;
  public_key_pem: string;
  private_key_pem: string;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const fingerprint = sha256Hex(publicKeyPem);
  return {
    key_id: `org-${fingerprint.slice(0, 12)}`,
    fingerprint_sha256: fingerprint,
    public_key_pem: publicKeyPem,
    private_key_pem: privateKeyPem,
  };
}

export function buildSignablePayload(packet: EvidencePacket): string {
  return canonicalJson({
    packet_id: packet.packet_id,
    system_name: packet.system_name,
    system_version: packet.system_version,
    redacted: Boolean(packet.redacted),
    item_count: packet.items.length,
    manifest_root_hash: packet.manifest_root_hash ?? "",
  });
}

export function signEvidenceManifest(packet: EvidencePacket): DetachedSignatureEnvelope {
  const mat = resolveSigningKey();
  const payload = buildSignablePayload(packet);
  const payloadDigest = sha256Hex(payload);
  const signature = crypto.sign(null, Buffer.from(payload, "utf-8"), mat.privateKey);

  const authenticityNotice =
    mat.keySource === "env_configured"
      ? "Signed with server-configured Ed25519 key. Keep private keys in a secret manager or KMS and verify key ownership externally."
      : "Signed with an ephemeral session Ed25519 key generated in memory (no TECHFILE_SIGNING_PRIVATE_KEY_PEM configured). Suitable for integrity/workflow verification, NOT legal issuer certification.";

  return {
    algorithm: "ed25519",
    key_id: mat.keyId,
    key_source: mat.keySource,
    signed_at: new Date().toISOString(),
    packet_id: packet.packet_id,
    manifest_root_hash: packet.manifest_root_hash ?? "",
    payload_digest_sha256: payloadDigest,
    signature_base64: signature.toString("base64"),
    public_key_pem: mat.publicKeyPem,
    authenticity_notice: authenticityNotice,
  };
}

function verifySignatureByAlgorithm(
  algorithm: string,
  payloadBuf: Buffer,
  publicKey: crypto.KeyObject,
  sigBuf: Buffer
): boolean {
  switch (algorithm) {
    case "ed25519":
      return crypto.verify(null, payloadBuf, publicKey, sigBuf);
    case "ecdsa-p256-sha256":
      return crypto.verify("sha256", payloadBuf, publicKey, sigBuf);
    case "ecdsa-p384-sha384":
      return crypto.verify("sha384", payloadBuf, publicKey, sigBuf);
    case "rsa-pss-sha256":
      return crypto.verify(
        "sha256",
        payloadBuf,
        {
          key: publicKey,
          padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
        },
        sigBuf
      );
    case "rsa-pkcs1-sha256":
      return crypto.verify(
        "sha256",
        payloadBuf,
        {
          key: publicKey,
          padding: crypto.constants.RSA_PKCS1_PADDING,
        },
        sigBuf
      );
    default:
      return false;
  }
}

export function verifyEvidenceManifestSignature(
  packet: EvidencePacket,
  envelope: DetachedSignatureEnvelope
): SignatureVerificationResult {
  const normalizedAlgo =
    typeof envelope?.algorithm === "string" ? envelope.algorithm.trim().toLowerCase() : "unknown";

  const baseNotice =
    envelope?.key_source === "external_kms"
      ? `Managed KMS/HSM (${normalizedAlgo}) signature verification checks cryptographic validity against the KMS public key. Confirm signer IAM/certificate chain in your cloud key registry.`
      : envelope?.key_source === "env_configured"
      ? "Ed25519 signature verification checks mathematical validity against the supplied public key. Confirm signer identity via your trusted key registry."
      : "Signature was created with an ephemeral session key. Cryptographic verification confirms the manifest has not changed since signing, not external legal identity.";

  if (
    !envelope ||
    !SUPPORTED_SIGNATURE_ALGORITHMS.has(normalizedAlgo) ||
    typeof envelope.signature_base64 !== "string" ||
    typeof envelope.public_key_pem !== "string" ||
    !envelope.signature_base64 ||
    !envelope.public_key_pem ||
    envelope.signature_base64.length > 1024 ||
    envelope.public_key_pem.length > 8192
  ) {
    return {
      valid: false,
      algorithm: normalizedAlgo,
      key_id: envelope?.key_id ?? "",
      key_source: envelope?.key_source ?? "unknown",
      manifest_matches_packet: false,
      payload_digest_matches: false,
      signature_verified: false,
      reason: "Incomplete, oversized, or unsupported signature envelope.",
      authenticity_notice: baseNotice,
    };
  }

  const manifestMatches =
    envelope.packet_id === packet.packet_id &&
    envelope.manifest_root_hash === (packet.manifest_root_hash ?? "");

  const payload = buildSignablePayload(packet);
  const computedDigest = sha256Hex(payload);
  const digestMatches = computedDigest === envelope.payload_digest_sha256;

  let signatureVerified = false;
  let reason: string | undefined;

  try {
    const publicKey = crypto.createPublicKey(envelope.public_key_pem);
    const sigBuf = Buffer.from(envelope.signature_base64, "base64");
    signatureVerified = verifySignatureByAlgorithm(
      normalizedAlgo,
      Buffer.from(payload, "utf-8"),
      publicKey,
      sigBuf
    );
    if (!signatureVerified) {
      reason = `Detached ${normalizedAlgo} signature did not verify against the packet manifest.`;
    }
  } catch {
    reason = `Invalid ${normalizedAlgo} public key or signature encoding.`;
  }

  if (!manifestMatches && !reason) {
    reason = "Packet ID or manifest root hash does not match signature envelope.";
  } else if (!digestMatches && !reason) {
    reason = "Canonical manifest payload digest does not match signature envelope.";
  }

  return {
    valid: manifestMatches && digestMatches && signatureVerified,
    algorithm: normalizedAlgo,
    key_id: envelope.key_id,
    key_source: envelope.key_source,
    manifest_matches_packet: manifestMatches,
    payload_digest_matches: digestMatches,
    signature_verified: signatureVerified,
    reason,
    authenticity_notice: baseNotice,
  };
}
