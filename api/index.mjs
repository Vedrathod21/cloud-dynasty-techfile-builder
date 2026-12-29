// src/apiApp.ts
import express2 from "express";

// src/techfile/kms.ts
import crypto3 from "node:crypto";
import fs from "node:fs/promises";
import net from "node:net";

// src/techfile/signing.ts
import crypto2 from "node:crypto";

// src/techfile/integrity.ts
import crypto from "node:crypto";
function canonicalJson(value) {
  if (value === null || value === void 0) {
    return JSON.stringify(null);
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value;
  const keys = Object.keys(obj).sort();
  const pairs = keys.filter((k) => obj[k] !== void 0).map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${pairs.join(",")}}`;
}
function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}
function computeEventHash(event) {
  const canonicalPayload = canonicalJson({
    event_id: event.event_id,
    timestamp: event.timestamp,
    timestamp_status: event.timestamp_status ?? "valid",
    source: event.source,
    category: event.category,
    severity: event.severity,
    message: event.message,
    model_version: event.model_version ?? null,
    user_id: event.user_id ?? null,
    session_id: event.session_id ?? null,
    input_hash: event.input_hash ?? null,
    output_hash: event.output_hash ?? null,
    decision: event.decision ?? null,
    human_action: event.human_action ?? null,
    risk_flag: event.risk_flag ?? null,
    metrics: event.metrics,
    tags: event.tags
  });
  return sha256Hex(canonicalPayload);
}
function computeEvidenceItemHash(item) {
  return sha256Hex(
    canonicalJson({
      category: item.category,
      articles: [...item.articles].sort(),
      annex_sections: [...item.annex_sections].sort(),
      details: item.details,
      source_events: item.source_events
    })
  );
}
var GENESIS_HASH = "0".repeat(64);
function buildHashChain(items) {
  const chain = [];
  let prev = GENESIS_HASH;
  items.forEach((item, index) => {
    const contentHash = item.integrity_hash ?? computeEvidenceItemHash(item);
    const chainHash = sha256Hex(
      canonicalJson({
        index,
        item_id: item.item_id,
        content_hash: contentHash,
        previous_hash: prev
      })
    );
    chain.push({
      index,
      item_id: item.item_id,
      content_hash: contentHash,
      previous_hash: prev,
      chain_hash: chainHash
    });
    prev = chainHash;
  });
  return {
    chain,
    root_hash: prev
  };
}
function verifyEvidencePacket(packet, options) {
  const strictMode = !options?.allowLegacyWithoutChain;
  const warnings = [];
  const itemResults = packet.items.map((item) => {
    const computed = computeEvidenceItemHash(item);
    const stored = item.integrity_hash ?? null;
    return {
      item_id: item.item_id,
      stored_hash: stored,
      computed_hash: computed,
      matches: stored === computed
    };
  });
  const { chain, root_hash: computedRoot } = buildHashChain(packet.items);
  const storedChain = Array.isArray(packet.hash_chain) ? packet.hash_chain : [];
  const chainPresent = storedChain.length > 0;
  let chainValid = chainPresent && storedChain.length === chain.length;
  if (chainValid) {
    for (let i = 0; i < chain.length; i += 1) {
      if (storedChain[i].item_id !== chain[i].item_id || storedChain[i].previous_hash !== chain[i].previous_hash || storedChain[i].content_hash !== chain[i].content_hash || storedChain[i].chain_hash !== chain[i].chain_hash) {
        chainValid = false;
        break;
      }
    }
  } else if (!chainPresent) {
    if (packet.items.length === 0) {
      chainValid = true;
    } else if (strictMode) {
      chainValid = false;
      warnings.push("Missing hash_chain on non-empty evidence packet (rejected in strict mode).");
    } else {
      chainValid = true;
      warnings.push("Legacy packet has no hash_chain; only item digests were checked.");
    }
  } else {
    warnings.push(
      `hash_chain length (${storedChain.length}) does not match item count (${chain.length}).`
    );
  }
  const storedRoot = typeof packet.manifest_root_hash === "string" && packet.manifest_root_hash.length > 0 ? packet.manifest_root_hash : null;
  const rootPresent = storedRoot !== null;
  let rootMatches = rootPresent && storedRoot === computedRoot;
  if (!rootPresent) {
    if (strictMode) {
      rootMatches = false;
      warnings.push("Missing manifest_root_hash (rejected in strict mode).");
    } else {
      rootMatches = true;
      warnings.push("Legacy packet has no manifest_root_hash.");
    }
  } else if (!rootMatches) {
    warnings.push("manifest_root_hash does not match computed hash-chain root.");
  }
  const allItemsMatch = itemResults.every((r) => r.matches);
  if (!allItemsMatch) {
    warnings.push("One or more evidence item SHA-256 digests do not match recomputed contents.");
  }
  return {
    valid: allItemsMatch && chainValid && rootMatches,
    strict_mode: strictMode,
    checked_items: itemResults.length,
    item_results: itemResults,
    chain_present: chainPresent,
    root_hash_present: rootPresent,
    chain_valid: chainValid,
    root_hash_matches: rootMatches,
    computed_root_hash: computedRoot,
    stored_root_hash: storedRoot,
    warnings,
    authenticity_notice: "Integrity verification confirms whether packet contents match recorded SHA-256 digests and chain links. It does not prove legal authenticity or issuer identity without an external digital signature / PKI certificate."
  };
}
function computeTechnicalFileManifestHash(tf) {
  return sha256Hex(
    canonicalJson({
      file_id: tf.file_id,
      system_name: tf.system_name,
      system_version: tf.system_version,
      provider: tf.provider,
      intended_purpose: tf.intended_purpose,
      packet_root: tf.evidence_packet?.manifest_root_hash ?? null,
      sections: tf.sections.map((s) => ({
        section_id: s.section_id,
        completeness: s.completeness,
        content_hash: sha256Hex(s.content),
        reviewer_notes_hash: s.reviewer_notes ? sha256Hex(s.reviewer_notes) : null
      }))
    })
  );
}

// src/techfile/signing.ts
var SUPPORTED_SIGNATURE_ALGORITHMS = /* @__PURE__ */ new Set([
  "ed25519",
  "ecdsa-p256-sha256",
  "ecdsa-p384-sha384",
  "rsa-pss-sha256",
  "rsa-pkcs1-sha256"
]);
var cachedSessionKey = null;
function resolveSigningKey() {
  const envPrivPem = process.env.TECHFILE_SIGNING_PRIVATE_KEY_PEM?.replace(/\\n/g, "\n").trim();
  if (envPrivPem) {
    const privateKey = crypto2.createPrivateKey(envPrivPem);
    const publicKeyPem = process.env.TECHFILE_SIGNING_PUBLIC_KEY_PEM?.replace(/\\n/g, "\n").trim() || crypto2.createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString();
    const keyId = process.env.TECHFILE_SIGNING_KEY_ID?.trim() || `env-${sha256Hex(publicKeyPem).slice(0, 12)}`;
    return {
      privateKey,
      publicKeyPem,
      keyId,
      keySource: "env_configured"
    };
  }
  if (!cachedSessionKey) {
    const { publicKey, privateKey } = crypto2.generateKeyPairSync("ed25519");
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    cachedSessionKey = {
      privateKey,
      publicKeyPem,
      keyId: `session-${sha256Hex(publicKeyPem).slice(0, 12)}`,
      keySource: "ephemeral_session"
    };
  }
  return cachedSessionKey;
}
function getActivePublicKeyInfo() {
  const mat = resolveSigningKey();
  return {
    algorithm: "ed25519",
    key_id: mat.keyId,
    key_source: mat.keySource,
    public_key_pem: mat.publicKeyPem,
    fingerprint_sha256: sha256Hex(mat.publicKeyPem)
  };
}
function buildSignablePayload(packet) {
  return canonicalJson({
    packet_id: packet.packet_id,
    system_name: packet.system_name,
    system_version: packet.system_version,
    redacted: Boolean(packet.redacted),
    item_count: packet.items.length,
    manifest_root_hash: packet.manifest_root_hash ?? ""
  });
}
function signEvidenceManifest(packet) {
  const mat = resolveSigningKey();
  const payload = buildSignablePayload(packet);
  const payloadDigest = sha256Hex(payload);
  const signature = crypto2.sign(null, Buffer.from(payload, "utf-8"), mat.privateKey);
  const authenticityNotice = mat.keySource === "env_configured" ? "Signed with server-configured Ed25519 key. Keep private keys in a secret manager or KMS and verify key ownership externally." : "Signed with an ephemeral session Ed25519 key generated in memory (no TECHFILE_SIGNING_PRIVATE_KEY_PEM configured). Suitable for integrity/workflow verification, NOT legal issuer certification.";
  return {
    algorithm: "ed25519",
    key_id: mat.keyId,
    key_source: mat.keySource,
    signed_at: (/* @__PURE__ */ new Date()).toISOString(),
    packet_id: packet.packet_id,
    manifest_root_hash: packet.manifest_root_hash ?? "",
    payload_digest_sha256: payloadDigest,
    signature_base64: signature.toString("base64"),
    public_key_pem: mat.publicKeyPem,
    authenticity_notice: authenticityNotice
  };
}
function verifySignatureByAlgorithm(algorithm, payloadBuf, publicKey, sigBuf) {
  switch (algorithm) {
    case "ed25519":
      return crypto2.verify(null, payloadBuf, publicKey, sigBuf);
    case "ecdsa-p256-sha256":
      return crypto2.verify("sha256", payloadBuf, publicKey, sigBuf);
    case "ecdsa-p384-sha384":
      return crypto2.verify("sha384", payloadBuf, publicKey, sigBuf);
    case "rsa-pss-sha256":
      return crypto2.verify(
        "sha256",
        payloadBuf,
        {
          key: publicKey,
          padding: crypto2.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: crypto2.constants.RSA_PSS_SALTLEN_DIGEST
        },
        sigBuf
      );
    case "rsa-pkcs1-sha256":
      return crypto2.verify(
        "sha256",
        payloadBuf,
        {
          key: publicKey,
          padding: crypto2.constants.RSA_PKCS1_PADDING
        },
        sigBuf
      );
    default:
      return false;
  }
}
function verifyEvidenceManifestSignature(packet, envelope) {
  const normalizedAlgo = typeof envelope?.algorithm === "string" ? envelope.algorithm.trim().toLowerCase() : "unknown";
  const baseNotice = envelope?.key_source === "external_kms" ? `Managed KMS/HSM (${normalizedAlgo}) signature verification checks cryptographic validity against the KMS public key. Confirm signer IAM/certificate chain in your cloud key registry.` : envelope?.key_source === "env_configured" ? "Ed25519 signature verification checks mathematical validity against the supplied public key. Confirm signer identity via your trusted key registry." : "Signature was created with an ephemeral session key. Cryptographic verification confirms the manifest has not changed since signing, not external legal identity.";
  if (!envelope || !SUPPORTED_SIGNATURE_ALGORITHMS.has(normalizedAlgo) || typeof envelope.signature_base64 !== "string" || typeof envelope.public_key_pem !== "string" || !envelope.signature_base64 || !envelope.public_key_pem || envelope.signature_base64.length > 1024 || envelope.public_key_pem.length > 8192) {
    return {
      valid: false,
      algorithm: normalizedAlgo,
      key_id: envelope?.key_id ?? "",
      key_source: envelope?.key_source ?? "unknown",
      manifest_matches_packet: false,
      payload_digest_matches: false,
      signature_verified: false,
      reason: "Incomplete, oversized, or unsupported signature envelope.",
      authenticity_notice: baseNotice
    };
  }
  const manifestMatches = envelope.packet_id === packet.packet_id && envelope.manifest_root_hash === (packet.manifest_root_hash ?? "");
  const payload = buildSignablePayload(packet);
  const computedDigest = sha256Hex(payload);
  const digestMatches = computedDigest === envelope.payload_digest_sha256;
  let signatureVerified = false;
  let reason;
  try {
    const publicKey = crypto2.createPublicKey(envelope.public_key_pem);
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
    authenticity_notice: baseNotice
  };
}

// src/techfile/kms.ts
var GCP_KEY_VERSION_RE = /^projects\/[a-zA-Z0-9._-]+\/locations\/[a-zA-Z0-9_-]+\/keyRings\/[a-zA-Z0-9_-]+\/cryptoKeys\/[a-zA-Z0-9_-]+\/cryptoKeyVersions\/[a-zA-Z0-9_-]+$/;
var AWS_REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-\d+$/;
var AWS_KEY_ID_RE = /^[a-zA-Z0-9:/_+=,.@-]{1,256}$/;
function validateExternalHttpsUrl(rawUrl, options = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Invalid external endpoint URL." };
  }
  const schemeOk = parsed.protocol === "https:" || options.allowHttp && parsed.protocol === "http:";
  if (!schemeOk) {
    return { ok: false, error: "External endpoint URL must use https://." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "External endpoint URL must not embed credentials." };
  }
  if (!options.allowPrivateHost) {
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host === "metadata.google.internal") {
      return { ok: false, error: "External endpoint host is not allowed (internal hostname)." };
    }
    if (isPrivateOrLoopbackIp(host)) {
      return { ok: false, error: "External endpoint host is not allowed (private/loopback IP)." };
    }
  }
  return { ok: true, url: parsed };
}
function isPrivateOrLoopbackIp(host) {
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
function detectConfiguredProvider() {
  const explicit = (process.env.TECHFILE_KMS_PROVIDER ?? "").trim().toLowerCase();
  if (explicit === "gcp" || explicit === "aws" || explicit === "webhook") {
    return explicit;
  }
  if (process.env.TECHFILE_GCP_KMS_KEY_VERSION?.trim()) return "gcp";
  if (process.env.TECHFILE_AWS_KMS_KEY_ID?.trim()) return "aws";
  if (process.env.TECHFILE_KMS_SIGN_URL?.trim()) return "webhook";
  return "local";
}
function getActiveSigningProviderStatus() {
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
        notice: "TECHFILE_GCP_KMS_KEY_VERSION must match projects/<p>/locations/<l>/keyRings/<kr>/cryptoKeys/<k>/cryptoKeyVersions/<v>."
      };
    }
    const hasCreds = Boolean(
      process.env.TECHFILE_GCP_ACCESS_TOKEN?.trim() || process.env.GOOGLE_SERVICE_ACCOUNT_JSON?.trim() || process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim() || process.env.TECHFILE_GCP_USE_METADATA === "true"
    );
    return {
      provider: "gcp_cloud_kms",
      configured_externally: hasCreds,
      key_id: keyVersion,
      key_source: "external_kms",
      algorithm: "gcp-cloud-kms-asymmetric",
      authenticity_level: "external_managed",
      notice: hasCreds ? "Google Cloud KMS asymmetric signing configured natively over HTTPS (cloudkms.googleapis.com)." : "TECHFILE_GCP_KMS_KEY_VERSION set, but no GCP credentials found (TECHFILE_GCP_ACCESS_TOKEN or GOOGLE_SERVICE_ACCOUNT_JSON). Requests fail closed."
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
      notice: validSpec && hasKeys ? `AWS KMS asymmetric signing configured natively via SigV4 in region ${region}.` : "AWS KMS selected, but AWS_REGION, TECHFILE_AWS_KMS_KEY_ID, or IAM access keys are incomplete/invalid. Requests fail closed."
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
        notice: "External KMS/HSM webhook signing endpoint is configured. Signing requests are transmitted over HTTPS with digest-only payloads."
      };
    }
    return {
      provider: "external_kms_webhook",
      configured_externally: false,
      key_id: "invalid-kms-url",
      key_source: "external_kms",
      algorithm: "ed25519",
      authenticity_level: "external_managed",
      notice: `TECHFILE_KMS_SIGN_URL rejected: ${urlCheck.error}`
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
      notice: "Using server-configured Ed25519 PEM key (TECHFILE_SIGNING_PRIVATE_KEY_PEM). Configure Google Cloud KMS, AWS KMS, or TECHFILE_KMS_SIGN_URL for HSM-backed signing."
    };
  }
  return {
    provider: "ephemeral_session_ed25519",
    configured_externally: false,
    key_id: localInfo.key_id,
    key_source: "ephemeral_session",
    algorithm: localInfo.algorithm,
    authenticity_level: "session_only",
    notice: "Using ephemeral in-memory session Ed25519 key. Set TECHFILE_GCP_KMS_KEY_VERSION, TECHFILE_AWS_KMS_KEY_ID, or TECHFILE_SIGNING_PRIVATE_KEY_PEM for persistent organizational signing."
  };
}
function mapGcpKmsAlgorithm(gcpAlgorithm) {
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
function base64UrlEncode(input) {
  return Buffer.from(input).toString("base64url");
}
async function resolveGcpAccessToken(options, fetchFn) {
  const directToken = (options.gcpAccessToken ?? process.env.TECHFILE_GCP_ACCESS_TOKEN ?? "").trim();
  if (directToken) return directToken;
  let saRaw = (options.gcpServiceAccountJson ?? process.env.GOOGLE_SERVICE_ACCOUNT_JSON ?? "").trim();
  if (!saRaw && process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim()) {
    saRaw = await fs.readFile(process.env.GOOGLE_APPLICATION_CREDENTIALS.trim(), "utf-8");
  }
  if (saRaw) {
    const parsed = JSON.parse(saRaw);
    if (!parsed.client_email || !parsed.private_key) {
      throw new Error("Google service account credentials missing client_email or private_key.");
    }
    const tokenUri = parsed.token_uri || "https://oauth2.googleapis.com/token";
    const uriCheck = validateExternalHttpsUrl(tokenUri, {
      allowPrivateHost: options.allowPrivateHostForTests,
      allowHttp: options.allowHttpForTests
    });
    if (!uriCheck.ok) {
      throw new Error(`Google OAuth token URI rejected: ${uriCheck.error}`);
    }
    const now = Math.floor(Date.now() / 1e3);
    const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
    const claims = base64UrlEncode(
      JSON.stringify({
        iss: parsed.client_email,
        sub: parsed.client_email,
        scope: "https://www.googleapis.com/auth/cloudkms",
        aud: tokenUri,
        iat: now,
        exp: now + 300
      })
    );
    const unsignedJwt = `${header}.${claims}`;
    const privateKey = crypto3.createPrivateKey(parsed.private_key);
    const sig = crypto3.sign("RSA-SHA256", Buffer.from(unsignedJwt, "utf-8"), privateKey);
    const assertion = `${unsignedJwt}.${sig.toString("base64url")}`;
    const tokenRes = await fetchFn(uriCheck.url.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion
      }).toString()
    });
    if (!tokenRes.ok) {
      throw new Error(`GCP OAuth2 token exchange failed (HTTP ${tokenRes.status}).`);
    }
    const tokenJson = await tokenRes.json();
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
    const metaJson = await metaRes.json();
    if (!metaJson.access_token) {
      throw new Error("GCE metadata response missing access_token.");
    }
    return metaJson.access_token;
  }
  throw new Error(
    "Google Cloud KMS configured without credentials. Set TECHFILE_GCP_ACCESS_TOKEN or GOOGLE_SERVICE_ACCOUNT_JSON."
  );
}
async function signWithGcpCloudKms(packet, payload, payloadDigest, options) {
  const keyVersion = (options.gcpKeyVersion ?? process.env.TECHFILE_GCP_KMS_KEY_VERSION ?? "").trim();
  if (!GCP_KEY_VERSION_RE.test(keyVersion)) {
    throw new Error(
      "Invalid GCP KMS key version format. Expected projects/<p>/locations/<l>/keyRings/<kr>/cryptoKeys/<k>/cryptoKeyVersions/<v>."
    );
  }
  const baseEndpoint = (options.kmsUrl ?? "https://cloudkms.googleapis.com").replace(/\/+$/, "");
  const endpointCheck = validateExternalHttpsUrl(baseEndpoint, {
    allowPrivateHost: options.allowPrivateHostForTests,
    allowHttp: options.allowHttpForTests
  });
  if (!endpointCheck.ok) {
    throw new Error(`GCP Cloud KMS endpoint rejected: ${endpointCheck.error}`);
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 8e3);
  try {
    const accessToken = await resolveGcpAccessToken(options, fetchFn);
    const commonHeaders = {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
      "Content-Type": "application/json"
    };
    const pubRes = await fetchFn(`${endpointCheck.url.origin}/v1/${keyVersion}/publicKey`, {
      method: "GET",
      headers: commonHeaders,
      signal: controller.signal
    });
    if (!pubRes.ok) {
      throw new Error(`GCP Cloud KMS publicKey lookup failed (HTTP ${pubRes.status}).`);
    }
    const pubJson = await pubRes.json();
    if (!pubJson.pem || !pubJson.algorithm) {
      throw new Error("GCP Cloud KMS publicKey response missing pem or algorithm.");
    }
    const mappedAlgo = mapGcpKmsAlgorithm(pubJson.algorithm);
    const payloadBuf = Buffer.from(payload, "utf-8");
    let signRequestBody;
    if (mappedAlgo === "ed25519") {
      signRequestBody = { data: payloadBuf.toString("base64") };
    } else if (mappedAlgo === "ecdsa-p384-sha384") {
      signRequestBody = {
        digest: { sha384: crypto3.createHash("sha384").update(payloadBuf).digest("base64") }
      };
    } else {
      signRequestBody = {
        digest: { sha256: crypto3.createHash("sha256").update(payloadBuf).digest("base64") }
      };
    }
    const signRes = await fetchFn(`${endpointCheck.url.origin}/v1/${keyVersion}:asymmetricSign`, {
      method: "POST",
      headers: commonHeaders,
      body: JSON.stringify(signRequestBody),
      signal: controller.signal
    });
    if (!signRes.ok) {
      throw new Error(`GCP Cloud KMS asymmetricSign failed (HTTP ${signRes.status}).`);
    }
    const signJson = await signRes.json();
    if (!signJson.signature) {
      throw new Error("GCP Cloud KMS asymmetricSign response missing signature.");
    }
    return {
      algorithm: mappedAlgo,
      key_id: keyVersion,
      key_source: "external_kms",
      kms_provider: "gcp_cloud_kms",
      kms_algorithm: pubJson.algorithm,
      signed_at: (/* @__PURE__ */ new Date()).toISOString(),
      packet_id: packet.packet_id,
      manifest_root_hash: packet.manifest_root_hash ?? "",
      payload_digest_sha256: payloadDigest,
      signature_base64: signJson.signature.slice(0, 2048),
      public_key_pem: pubJson.pem.slice(0, 8192),
      authenticity_notice: `Signed natively via Google Cloud KMS (${pubJson.algorithm}). Verify IAM key policy and HSM protection level in Google Cloud Console.`
    };
  } finally {
    clearTimeout(timeout);
  }
}
function mapAwsKmsAlgorithm(awsAlgorithm) {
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
function hmacSha256(key, data) {
  return crypto3.createHmac("sha256", key).update(data, "utf-8").digest();
}
function buildAwsSigV4Headers(params) {
  const now = params.now ?? /* @__PURE__ */ new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const contentType = "application/x-amz-json-1.1";
  const canonicalHeadersMap = {
    "content-type": contentType,
    host: params.host,
    "x-amz-date": amzDate,
    "x-amz-target": params.target
  };
  if (params.sessionToken) {
    canonicalHeadersMap["x-amz-security-token"] = params.sessionToken;
  }
  const sortedHeaderNames = Object.keys(canonicalHeadersMap).sort();
  const canonicalHeaders = sortedHeaderNames.map((k) => `${k}:${canonicalHeadersMap[k].trim()}
`).join("");
  const signedHeaders = sortedHeaderNames.join(";");
  const payloadHash = sha256Hex(params.body);
  const canonicalRequest = [
    params.method,
    "/",
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join("\n");
  const credentialScope = `${dateStamp}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest)
  ].join("\n");
  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, params.service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = hmacSha256(kSigning, stringToSign).toString("hex");
  const headers = {
    "Content-Type": contentType,
    "X-Amz-Date": amzDate,
    "X-Amz-Target": params.target,
    Authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`
  };
  if (params.sessionToken) {
    headers["X-Amz-Security-Token"] = params.sessionToken;
  }
  return headers;
}
function spkiDerBase64ToPem(derBase64) {
  const derBuf = Buffer.from(derBase64, "base64");
  const keyObj = crypto3.createPublicKey({ key: derBuf, format: "der", type: "spki" });
  return keyObj.export({ type: "spki", format: "pem" }).toString();
}
async function signWithAwsKms(packet, payload, payloadDigest, options) {
  const keyId = (options.awsKeyId ?? process.env.TECHFILE_AWS_KMS_KEY_ID ?? "").trim();
  const region = (options.awsRegion ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION ?? "").trim();
  const accessKeyId = (options.awsAccessKeyId ?? process.env.AWS_ACCESS_KEY_ID ?? "").trim();
  const secretAccessKey = (options.awsSecretAccessKey ?? process.env.AWS_SECRET_ACCESS_KEY ?? "").trim();
  const sessionToken = (options.awsSessionToken ?? process.env.AWS_SESSION_TOKEN ?? "").trim() || void 0;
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
    allowHttp: options.allowHttpForTests
  });
  if (!endpointCheck.ok) {
    throw new Error(`AWS KMS endpoint rejected: ${endpointCheck.error}`);
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 8e3);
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
      sessionToken
    });
    const pubRes = await fetchFn(`${endpointCheck.url.origin}/`, {
      method: "POST",
      headers: getPubHeaders,
      body: getPubBody,
      signal: controller.signal
    });
    if (!pubRes.ok) {
      throw new Error(`AWS KMS GetPublicKey failed (HTTP ${pubRes.status}).`);
    }
    const pubJson = await pubRes.json();
    if (!pubJson.PublicKey || !Array.isArray(pubJson.SigningAlgorithms)) {
      throw new Error("AWS KMS GetPublicKey response missing PublicKey or SigningAlgorithms.");
    }
    const preferredOrder = [
      process.env.TECHFILE_AWS_KMS_SIGNING_ALGORITHM?.trim(),
      "ECDSA_SHA_256",
      "ECDSA_SHA_384",
      "RSASSA_PSS_SHA_256",
      "RSASSA_PKCS1_V1_5_SHA_256"
    ].filter((v) => Boolean(v));
    const chosenAwsAlgo = preferredOrder.find((a) => pubJson.SigningAlgorithms.includes(a));
    if (!chosenAwsAlgo) {
      throw new Error(
        `No supported AWS KMS signing algorithm found in [${pubJson.SigningAlgorithms.join(", ")}].`
      );
    }
    const mappedAlgo = mapAwsKmsAlgorithm(chosenAwsAlgo);
    const publicKeyPem = spkiDerBase64ToPem(pubJson.PublicKey);
    const payloadBuf = Buffer.from(payload, "utf-8");
    const digestBuf = mappedAlgo === "ecdsa-p384-sha384" ? crypto3.createHash("sha384").update(payloadBuf).digest() : crypto3.createHash("sha256").update(payloadBuf).digest();
    const signBody = JSON.stringify({
      KeyId: pubJson.KeyId || keyId,
      Message: digestBuf.toString("base64"),
      MessageType: "DIGEST",
      SigningAlgorithm: chosenAwsAlgo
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
      sessionToken
    });
    const signRes = await fetchFn(`${endpointCheck.url.origin}/`, {
      method: "POST",
      headers: signHeaders,
      body: signBody,
      signal: controller.signal
    });
    if (!signRes.ok) {
      throw new Error(`AWS KMS Sign failed (HTTP ${signRes.status}).`);
    }
    const signJson = await signRes.json();
    if (!signJson.Signature) {
      throw new Error("AWS KMS Sign response missing Signature.");
    }
    return {
      algorithm: mappedAlgo,
      key_id: signJson.KeyId || pubJson.KeyId || keyId,
      key_source: "external_kms",
      kms_provider: "aws_kms",
      kms_algorithm: chosenAwsAlgo,
      signed_at: (/* @__PURE__ */ new Date()).toISOString(),
      packet_id: packet.packet_id,
      manifest_root_hash: packet.manifest_root_hash ?? "",
      payload_digest_sha256: payloadDigest,
      signature_base64: signJson.Signature.slice(0, 2048),
      public_key_pem: publicKeyPem.slice(0, 8192),
      authenticity_notice: `Signed natively via AWS KMS (${chosenAwsAlgo}, region ${region}). Verify IAM key policy and ARN ownership in AWS IAM/KMS.`
    };
  } finally {
    clearTimeout(timeout);
  }
}
async function signEvidenceManifestWithProvider(packet, options = {}) {
  const payload = buildSignablePayload(packet);
  const payloadDigest = sha256Hex(payload);
  const selectedProvider = options.provider ?? (options.gcpKeyVersion ? "gcp" : options.awsKeyId ? "aws" : options.kmsUrl ? "webhook" : detectConfiguredProvider());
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
    allowHttp: options.allowHttpForTests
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
    key_id: keyId || void 0
  });
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json"
  };
  if (authToken) {
    headers.Authorization = `Bearer ${authToken}`;
    const hmac = crypto3.createHmac("sha256", authToken).update(body).digest("hex");
    headers["X-Techfile-Signature"] = `sha256=${hmac}`;
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 5e3);
  try {
    const fetchFn = options.fetchImpl ?? fetch;
    const res = await fetchFn(check.url.toString(), {
      method: "POST",
      headers,
      body,
      signal: controller.signal
    });
    if (!res.ok) {
      throw new Error(`External KMS webhook returned HTTP ${res.status}.`);
    }
    const data = await res.json();
    if (typeof data.signature_base64 !== "string" || typeof data.public_key_pem !== "string" || !data.signature_base64 || !data.public_key_pem) {
      throw new Error("External KMS response missing signature_base64 or public_key_pem.");
    }
    const rawAlgo = typeof data.algorithm === "string" ? data.algorithm.trim().toLowerCase() : "ed25519";
    const algorithm = SUPPORTED_SIGNATURE_ALGORITHMS.has(rawAlgo) ? rawAlgo : "ed25519";
    return {
      algorithm,
      key_id: typeof data.key_id === "string" && data.key_id ? data.key_id : keyId || "external-kms",
      key_source: "external_kms",
      kms_provider: typeof data.provider === "string" ? data.provider : "external_kms_webhook",
      signed_at: (/* @__PURE__ */ new Date()).toISOString(),
      packet_id: packet.packet_id,
      manifest_root_hash: packet.manifest_root_hash ?? "",
      payload_digest_sha256: payloadDigest,
      signature_base64: data.signature_base64.slice(0, 2048),
      public_key_pem: data.public_key_pem.slice(0, 8192),
      authenticity_notice: "Signed via configured external KMS/HSM webhook endpoint. Verify signer identity and certificate chain against your organization's trusted registry."
    };
  } finally {
    clearTimeout(timeout);
  }
}

// src/techfile/rateLimiter.ts
var MemoryRateLimitStore = class {
  mode = "memory";
  hits = /* @__PURE__ */ new Map();
  async check(key, maxRequests, windowMs) {
    const now = Date.now();
    const recent = (this.hits.get(key) ?? []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxRequests) {
      return {
        allowed: false,
        count: recent.length,
        limit: maxRequests,
        resetAtMs: recent[0] + windowMs
      };
    }
    recent.push(now);
    this.hits.set(key, recent);
    if (this.hits.size > 2e3) {
      const oldestKey = this.hits.keys().next().value;
      if (oldestKey) this.hits.delete(oldestKey);
    }
    return {
      allowed: true,
      count: recent.length,
      limit: maxRequests,
      resetAtMs: now + windowMs
    };
  }
};
var RedisRestRateLimitStore = class {
  mode = "redis_rest";
  endpoint;
  token;
  fallback;
  fetchImpl;
  constructor(restUrl, restToken, options = {}) {
    const checked = validateExternalHttpsUrl(restUrl, {
      allowPrivateHost: options.allowPrivateHostForTests,
      allowHttp: options.allowHttpForTests
    });
    if (!checked.ok) {
      throw new Error(`Invalid REDIS_REST_URL: ${checked.error}`);
    }
    this.endpoint = checked.url.toString().replace(/\/+$/, "");
    this.token = restToken;
    this.fallback = new MemoryRateLimitStore();
    this.fetchImpl = options.fetchImpl ?? fetch;
  }
  async check(key, maxRequests, windowMs) {
    const now = Date.now();
    const bucket = Math.floor(now / windowMs);
    const redisKey = `techfile:rl:${key}:${bucket}`;
    const ttlSeconds = Math.max(1, Math.ceil(windowMs / 1e3));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    try {
      const res = await this.fetchImpl(`${this.endpoint}/pipeline`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.token}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify([
          ["INCR", redisKey],
          ["EXPIRE", redisKey, String(ttlSeconds), "NX"]
        ]),
        signal: controller.signal
      });
      if (!res.ok) {
        return this.fallback.check(key, maxRequests, windowMs);
      }
      const data = await res.json();
      const count = Number(data?.[0]?.result ?? 1);
      if (!Number.isFinite(count) || count < 1) {
        return this.fallback.check(key, maxRequests, windowMs);
      }
      return {
        allowed: count <= maxRequests,
        count,
        limit: maxRequests,
        resetAtMs: (bucket + 1) * windowMs
      };
    } catch {
      return this.fallback.check(key, maxRequests, windowMs);
    } finally {
      clearTimeout(timer);
    }
  }
};
function createDefaultRateLimitStore() {
  const url = process.env.REDIS_REST_URL?.trim();
  const token = process.env.REDIS_REST_TOKEN?.trim();
  if (url && token) {
    try {
      return {
        store: new RedisRestRateLimitStore(url, token),
        configuredMode: "redis_rest"
      };
    } catch (err) {
      return {
        store: new MemoryRateLimitStore(),
        configuredMode: "memory",
        warning: err instanceof Error ? err.message : "Invalid Redis REST configuration."
      };
    }
  }
  return { store: new MemoryRateLimitStore(), configuredMode: "memory" };
}
function createDistributedRateLimiter(store, maxRequests = 120, windowMs = 6e4) {
  return async (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || "unknown";
    const result = await store.check(ip, maxRequests, windowMs);
    res.setHeader("X-RateLimit-Limit", String(result.limit));
    res.setHeader("X-RateLimit-Remaining", String(Math.max(0, result.limit - result.count)));
    res.setHeader("X-RateLimit-Mode", store.mode);
    if (!result.allowed) {
      res.status(429).json({ error: "Too many requests. Please wait a moment and try again." });
      return;
    }
    next();
  };
}

// src/techfile/models.ts
var EventCategory = /* @__PURE__ */ ((EventCategory2) => {
  EventCategory2["INFERENCE"] = "inference";
  EventCategory2["HUMAN_OVERSIGHT"] = "human_oversight";
  EventCategory2["DECISION"] = "decision";
  EventCategory2["OVERRIDE"] = "override";
  EventCategory2["ERROR"] = "error";
  EventCategory2["SECURITY"] = "security";
  EventCategory2["PERFORMANCE"] = "performance";
  EventCategory2["DATA_ACCESS"] = "data_access";
  EventCategory2["MODEL_UPDATE"] = "model_update";
  EventCategory2["SYSTEM_HEALTH"] = "system_health";
  EventCategory2["RISK_SIGNAL"] = "risk_signal";
  EventCategory2["AUDIT"] = "audit";
  EventCategory2["OTHER"] = "other";
  return EventCategory2;
})(EventCategory || {});
var AIActArticle = /* @__PURE__ */ ((AIActArticle2) => {
  AIActArticle2["ART_9"] = "Article 9 \u2013 Risk Management";
  AIActArticle2["ART_11"] = "Article 11 \u2013 Technical Documentation (Annex IV)";
  AIActArticle2["ART_12"] = "Article 12 \u2013 Record-keeping";
  AIActArticle2["ART_13"] = "Article 13 \u2013 Transparency & Instructions";
  AIActArticle2["ART_14"] = "Article 14 \u2013 Human Oversight";
  AIActArticle2["ART_15"] = "Article 15 \u2013 Accuracy, Robustness & Cybersecurity";
  AIActArticle2["ANNEX_IV"] = "Annex IV \u2013 Technical File Elements";
  return AIActArticle2;
})(AIActArticle || {});

// src/techfile/mapper.ts
var OVERSIGHT_ACTIONS = /* @__PURE__ */ new Set(["override", "reject", "stop", "halt", "intervene"]);
var AIActMapper = class _AIActMapper {
  static MAPPER_VERSION = "2.0.0";
  static CATEGORY_TO_ARTICLES = {
    ["inference" /* INFERENCE */]: ["Article 12 \u2013 Record-keeping" /* ART_12 */, "Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */, "Annex IV \u2013 Technical File Elements" /* ANNEX_IV */],
    ["human_oversight" /* HUMAN_OVERSIGHT */]: ["Article 14 \u2013 Human Oversight" /* ART_14 */, "Article 12 \u2013 Record-keeping" /* ART_12 */, "Annex IV \u2013 Technical File Elements" /* ANNEX_IV */],
    ["decision" /* DECISION */]: ["Article 12 \u2013 Record-keeping" /* ART_12 */, "Article 13 \u2013 Transparency & Instructions" /* ART_13 */, "Article 14 \u2013 Human Oversight" /* ART_14 */],
    ["override" /* OVERRIDE */]: ["Article 14 \u2013 Human Oversight" /* ART_14 */, "Article 12 \u2013 Record-keeping" /* ART_12 */, "Annex IV \u2013 Technical File Elements" /* ANNEX_IV */],
    ["error" /* ERROR */]: ["Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */, "Article 9 \u2013 Risk Management" /* ART_9 */, "Article 12 \u2013 Record-keeping" /* ART_12 */],
    ["security" /* SECURITY */]: ["Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */, "Article 9 \u2013 Risk Management" /* ART_9 */, "Article 12 \u2013 Record-keeping" /* ART_12 */],
    ["performance" /* PERFORMANCE */]: ["Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */, "Article 11 \u2013 Technical Documentation (Annex IV)" /* ART_11 */, "Annex IV \u2013 Technical File Elements" /* ANNEX_IV */],
    ["data_access" /* DATA_ACCESS */]: ["Article 12 \u2013 Record-keeping" /* ART_12 */, "Annex IV \u2013 Technical File Elements" /* ANNEX_IV */],
    ["model_update" /* MODEL_UPDATE */]: ["Article 11 \u2013 Technical Documentation (Annex IV)" /* ART_11 */, "Annex IV \u2013 Technical File Elements" /* ANNEX_IV */, "Article 9 \u2013 Risk Management" /* ART_9 */],
    ["system_health" /* SYSTEM_HEALTH */]: ["Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */, "Article 12 \u2013 Record-keeping" /* ART_12 */],
    ["risk_signal" /* RISK_SIGNAL */]: ["Article 9 \u2013 Risk Management" /* ART_9 */, "Article 12 \u2013 Record-keeping" /* ART_12 */, "Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */],
    ["audit" /* AUDIT */]: ["Article 12 \u2013 Record-keeping" /* ART_12 */, "Article 11 \u2013 Technical Documentation (Annex IV)" /* ART_11 */],
    ["other" /* OTHER */]: ["Article 12 \u2013 Record-keeping" /* ART_12 */]
  };
  static CATEGORY_TO_ANNEX = {
    ["inference" /* INFERENCE */]: ["3. Monitoring, functioning and control" /* S3_MONITORING */, "2. Detailed description of elements and development process" /* S2_DEVELOPMENT */],
    ["human_oversight" /* HUMAN_OVERSIGHT */]: ["3. Monitoring, functioning and control" /* S3_MONITORING */, "2. Detailed description of elements and development process" /* S2_DEVELOPMENT */],
    ["decision" /* DECISION */]: ["3. Monitoring, functioning and control" /* S3_MONITORING */],
    ["override" /* OVERRIDE */]: ["3. Monitoring, functioning and control" /* S3_MONITORING */],
    ["error" /* ERROR */]: ["3. Monitoring, functioning and control" /* S3_MONITORING */, "5. Risk management system (Article 9)" /* S5_RISK */],
    ["security" /* SECURITY */]: ["2. Detailed description of elements and development process" /* S2_DEVELOPMENT */, "5. Risk management system (Article 9)" /* S5_RISK */],
    ["performance" /* PERFORMANCE */]: ["4. Appropriateness of performance metrics" /* S4_METRICS */, "3. Monitoring, functioning and control" /* S3_MONITORING */],
    ["data_access" /* DATA_ACCESS */]: ["2. Detailed description of elements and development process" /* S2_DEVELOPMENT */],
    ["model_update" /* MODEL_UPDATE */]: ["6. Lifecycle changes" /* S6_CHANGES */, "2. Detailed description of elements and development process" /* S2_DEVELOPMENT */],
    ["system_health" /* SYSTEM_HEALTH */]: ["3. Monitoring, functioning and control" /* S3_MONITORING */],
    ["risk_signal" /* RISK_SIGNAL */]: ["5. Risk management system (Article 9)" /* S5_RISK */, "3. Monitoring, functioning and control" /* S3_MONITORING */],
    ["audit" /* AUDIT */]: ["1. General description of the AI system" /* S1_GENERAL */, "3. Monitoring, functioning and control" /* S3_MONITORING */],
    ["other" /* OTHER */]: ["3. Monitoring, functioning and control" /* S3_MONITORING */]
  };
  mapEvent(event) {
    const articles = [..._AIActMapper.CATEGORY_TO_ARTICLES[event.category] ?? ["Article 12 \u2013 Record-keeping" /* ART_12 */]];
    const annex = [..._AIActMapper.CATEGORY_TO_ANNEX[event.category] ?? ["3. Monitoring, functioning and control" /* S3_MONITORING */]];
    const reasons = [
      event.category_source === "explicit" ? `Explicit category '${event.category}' matched RULE-${event.category.toUpperCase()}.` : event.category_source === "heuristic" ? `Heuristic keyword match inferred category '${event.category}'.` : `Unclassified event routed to baseline Article 12 record-keeping.`
    ];
    if (event.human_action && OVERSIGHT_ACTIONS.has(event.human_action)) {
      if (!articles.includes("Article 14 \u2013 Human Oversight" /* ART_14 */)) articles.push("Article 14 \u2013 Human Oversight" /* ART_14 */);
      if (!annex.includes("3. Monitoring, functioning and control" /* S3_MONITORING */)) annex.push("3. Monitoring, functioning and control" /* S3_MONITORING */);
      reasons.push(`Enriched with Article 14 due to human_action='${event.human_action}'.`);
    }
    if (event.risk_flag) {
      if (!articles.includes("Article 9 \u2013 Risk Management" /* ART_9 */)) articles.push("Article 9 \u2013 Risk Management" /* ART_9 */);
      if (!annex.includes("5. Risk management system (Article 9)" /* S5_RISK */)) annex.push("5. Risk management system (Article 9)" /* S5_RISK */);
      reasons.push("Enriched with Article 9 / Annex IV \xA75 due to risk_flag=true.");
    }
    if (Object.keys(event.metrics).length > 0) {
      if (!articles.includes("Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */)) articles.push("Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */);
      if (!annex.includes("4. Appropriateness of performance metrics" /* S4_METRICS */)) annex.push("4. Appropriateness of performance metrics" /* S4_METRICS */);
      reasons.push(
        `Enriched with Article 15 / Annex IV \xA74 due to numeric metrics (${Object.keys(event.metrics).join(", ")}).`
      );
    }
    const contradictions = this.detectContradictions(event);
    let provenance = "inferred";
    if (contradictions.length > 0 || event.timestamp_status !== "valid" || event.category === "other" /* OTHER */) {
      provenance = "requires_verification";
    } else if (event.category_source === "explicit") {
      provenance = "detected";
    } else {
      provenance = "inferred";
    }
    const confidence = contradictions.length > 0 ? 0.55 : event.category === "other" /* OTHER */ ? 0.45 : event.category_source === "explicit" ? 0.95 : 0.78;
    return {
      event_ids: [event.event_id],
      articles,
      annex_sections: annex,
      evidence_type: this.evidenceType(event),
      provenance,
      description: this.describe(event),
      explanation: reasons.join(" "),
      confidence,
      contradictions
    };
  }
  detectContradictions(event) {
    const issues = [];
    if (event.human_action === "approve" && event.risk_flag) {
      issues.push("Human action 'approve' occurred while risk_flag=true \u2014 verify override rationale.");
    }
    if (event.human_action === "approve" && (event.severity === "error" || event.severity === "critical")) {
      issues.push(`Human approval recorded on a '${event.severity}' severity event.`);
    }
    if (event.category === "override" /* OVERRIDE */ && !event.human_action) {
      issues.push("Override category declared without specifying human_action.");
    }
    if (event.human_action && OVERSIGHT_ACTIONS.has(event.human_action) && !event.user_id) {
      issues.push(`Oversight action '${event.human_action}' missing operator user_id / operator_id.`);
    }
    if (event.duplicate_of) {
      issues.push(`Duplicate event_id matches earlier event '${event.duplicate_of}'.`);
    }
    return issues;
  }
  mapBatch(events) {
    return events.map((e) => this.mapEvent(e));
  }
  aggregateByArticle(mappings) {
    const result = {};
    for (const m of mappings) {
      for (const a of m.articles) {
        if (!result[a]) result[a] = [];
        result[a].push(m);
      }
    }
    return result;
  }
  aggregateByAnnex(mappings) {
    const result = {};
    for (const m of mappings) {
      for (const s of m.annex_sections) {
        if (!result[s]) result[s] = [];
        result[s].push(m);
      }
    }
    return result;
  }
  buildArticleCoverage(mappings) {
    const grouped = this.aggregateByArticle(mappings);
    return Object.values(AIActArticle).map((article) => {
      const list = grouped[article] ?? [];
      const needsVerificationCount = list.filter((m) => m.provenance === "requires_verification").length;
      let provenance = "missing";
      if (list.length > 0) {
        if (needsVerificationCount > 0) {
          provenance = "requires_verification";
        } else if (list.some((m) => m.provenance === "detected")) {
          provenance = "detected";
        } else {
          provenance = "inferred";
        }
      }
      return {
        article,
        short_label: article.split("\u2013")[0].trim(),
        event_count: list.length,
        evidence_types: Array.from(new Set(list.map((m) => m.evidence_type))).sort(),
        annex_sections: Array.from(new Set(list.flatMap((m) => m.annex_sections))).sort(),
        sample_event_ids: Array.from(new Set(list.flatMap((m) => m.event_ids))).slice(0, 6),
        provenance,
        needs_verification_count: needsVerificationCount
      };
    });
  }
  getPolicyRules() {
    const rules = Object.values(EventCategory).map((category) => {
      const articles = _AIActMapper.CATEGORY_TO_ARTICLES[category] ?? ["Article 12 \u2013 Record-keeping" /* ART_12 */];
      const annex = _AIActMapper.CATEGORY_TO_ANNEX[category] ?? ["3. Monitoring, functioning and control" /* S3_MONITORING */];
      let evidenceType = "general_log";
      if (category === "human_oversight" /* HUMAN_OVERSIGHT */ || category === "override" /* OVERRIDE */) {
        evidenceType = "oversight_action";
      } else if (category === "performance" /* PERFORMANCE */) {
        evidenceType = "performance_metric";
      } else if (category === "security" /* SECURITY */) {
        evidenceType = "security_event";
      } else if (category === "risk_signal" /* RISK_SIGNAL */) {
        evidenceType = "risk_signal";
      } else if (category === "model_update" /* MODEL_UPDATE */) {
        evidenceType = "lifecycle_change";
      } else if (category === "inference" /* INFERENCE */ || category === "decision" /* DECISION */) {
        evidenceType = "operational_log";
      }
      return {
        id: `RULE-${category.toUpperCase()}`,
        category,
        trigger: `category == "${category}"`,
        articles: [...articles],
        annex_sections: [...annex],
        evidence_type: evidenceType
      };
    });
    rules.push(
      {
        id: "RULE-ENRICH-OVERSIGHT",
        category: "enrichment",
        trigger: 'human_action in {"override", "reject", "stop", "halt", "intervene"}',
        articles: ["Article 14 \u2013 Human Oversight" /* ART_14 */],
        annex_sections: ["3. Monitoring, functioning and control" /* S3_MONITORING */],
        evidence_type: "oversight_action"
      },
      {
        id: "RULE-ENRICH-RISK",
        category: "enrichment",
        trigger: "risk_flag == true",
        articles: ["Article 9 \u2013 Risk Management" /* ART_9 */],
        annex_sections: ["5. Risk management system (Article 9)" /* S5_RISK */],
        evidence_type: "risk_signal"
      },
      {
        id: "RULE-ENRICH-METRICS",
        category: "enrichment",
        trigger: "metrics object is non-empty",
        articles: ["Article 15 \u2013 Accuracy, Robustness & Cybersecurity" /* ART_15 */],
        annex_sections: ["4. Appropriateness of performance metrics" /* S4_METRICS */],
        evidence_type: "performance_metric"
      }
    );
    return rules;
  }
  evidenceType(event) {
    if (event.category === "human_oversight" /* HUMAN_OVERSIGHT */ || event.human_action) {
      return "oversight_action";
    }
    if (event.category === "performance" /* PERFORMANCE */ || Object.keys(event.metrics).length > 0) {
      return "performance_metric";
    }
    if (event.category === "security" /* SECURITY */) {
      return "security_event";
    }
    if (event.category === "risk_signal" /* RISK_SIGNAL */ || event.risk_flag) {
      return "risk_signal";
    }
    if (event.category === "model_update" /* MODEL_UPDATE */) {
      return "lifecycle_change";
    }
    if (event.category === "inference" /* INFERENCE */ || event.category === "decision" /* DECISION */) {
      return "operational_log";
    }
    return "general_log";
  }
  describe(event) {
    const parts = [`[${event.category}] ${event.message.slice(0, 200)}`];
    if (event.human_action) parts.push(`Human action: ${event.human_action}`);
    if (event.decision) parts.push(`Decision: ${event.decision}`);
    if (Object.keys(event.metrics).length > 0) {
      parts.push(`Metrics: ${JSON.stringify(event.metrics)}`);
    }
    if (event.risk_flag) parts.push("Risk flag raised");
    return parts.join(" | ");
  }
};

// src/techfile/generator.ts
import crypto4 from "node:crypto";
var TechnicalFileGenerator = class {
  systemName;
  systemVersion;
  provider;
  intendedPurpose;
  mapper = new AIActMapper();
  constructor(systemName, systemVersion, provider, intendedPurpose) {
    this.systemName = systemName;
    this.systemVersion = systemVersion;
    this.provider = provider;
    this.intendedPurpose = intendedPurpose;
  }
  generate(events, periodStart, periodEnd, options) {
    const mappings = this.mapper.mapBatch(events);
    const packet = this.buildEvidencePacket(
      events,
      mappings,
      periodStart,
      periodEnd,
      Boolean(options?.redacted)
    );
    const sections = this.buildSections(events, packet);
    const tf = {
      file_id: `TF-${crypto4.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
      system_name: this.systemName,
      system_version: this.systemVersion,
      provider: this.provider,
      intended_purpose: this.intendedPurpose,
      generated_at: (/* @__PURE__ */ new Date()).toISOString(),
      sections,
      evidence_packet: packet,
      metadata: {
        event_count: events.length,
        mapping_count: mappings.length,
        redacted: Boolean(options?.redacted),
        mapper_version: AIActMapper.MAPPER_VERSION,
        generator: "TECHFILE BUILDER v2.0.0",
        brand: "CLOUD DYNASTY"
      }
    };
    tf.manifest_hash = computeTechnicalFileManifestHash(tf);
    return tf;
  }
  buildEvidencePacket(events, mappings, periodStart, periodEnd, redacted = false) {
    const items = [];
    const byType = /* @__PURE__ */ new Map();
    for (let i = 0; i < events.length; i += 1) {
      const event = events[i];
      const mapping = mappings[i];
      const list = byType.get(mapping.evidence_type) ?? [];
      list.push({ event, mapping });
      byType.set(mapping.evidence_type, list);
    }
    for (const [etype, pairs] of Array.from(byType.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
      const articles = Array.from(
        new Set(pairs.flatMap((p) => p.mapping.articles))
      ).sort();
      const annex = Array.from(
        new Set(pairs.flatMap((p) => p.mapping.annex_sections))
      ).sort();
      const contradictions = Array.from(
        new Set(pairs.flatMap((p) => p.mapping.contradictions))
      );
      const severities = {};
      for (const p of pairs) {
        severities[p.event.severity] = (severities[p.event.severity] ?? 0) + 1;
      }
      const allSources = Array.from(new Set(pairs.map((p) => p.event.source))).sort();
      const allActions = Array.from(
        new Set(pairs.map((p) => p.event.human_action).filter((x) => Boolean(x)))
      ).sort();
      const provenance = contradictions.length > 0 || pairs.some((p) => p.mapping.provenance === "requires_verification") ? "requires_verification" : pairs.some((p) => p.mapping.provenance === "detected") ? "detected" : "inferred";
      const eventIds = pairs.slice(0, 50).map((p) => p.event.event_id);
      const details = {
        count: pairs.length,
        sample_messages: pairs.slice(0, 5).map((p) => p.event.message.slice(0, 140)),
        severities,
        sources: allSources.slice(0, 20),
        total_sources: allSources.length,
        human_actions: allActions.slice(0, 20),
        metrics_summary: this.summarizeMetrics(pairs.map((p) => p.event))
      };
      const label = etype.split("_").map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
      const itemBase = {
        category: etype,
        articles,
        annex_sections: annex,
        details,
        source_events: eventIds
      };
      const integrityHash = computeEvidenceItemHash(itemBase);
      items.push({
        item_id: `EV-${crypto4.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase()}`,
        title: `${label} Evidence (${pairs.length} events)`,
        category: etype,
        provenance,
        articles,
        annex_sections: annex,
        summary: `Aggregated ${pairs.length} runtime events of type '${etype}' mapped to AI Act requirements.`,
        details,
        source_events: eventIds,
        total_source_events: pairs.length,
        generated_at: (/* @__PURE__ */ new Date()).toISOString(),
        integrity_hash: integrityHash,
        contradictions
      });
    }
    const categories = {};
    const severityDistribution = {};
    for (const e of events) {
      categories[e.category] = (categories[e.category] ?? 0) + 1;
      severityDistribution[e.severity] = (severityDistribution[e.severity] ?? 0) + 1;
    }
    const validTimestamps = events.filter((e) => e.timestamp_status === "valid" && e.timestamp).map((e) => e.timestamp).sort();
    const { chain, root_hash } = buildHashChain(items);
    return {
      packet_id: `PKT-${crypto4.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`,
      system_name: this.systemName,
      system_version: this.systemVersion,
      provider: this.provider,
      generated_at: (/* @__PURE__ */ new Date()).toISOString(),
      period_start: periodStart ?? (validTimestamps.length ? validTimestamps[0] : null),
      period_end: periodEnd ?? (validTimestamps.length ? validTimestamps[validTimestamps.length - 1] : null),
      items,
      summary_stats: {
        total_events: events.length,
        evidence_items: items.length,
        categories,
        severity_distribution: severityDistribution,
        oversight_actions: events.filter((e) => Boolean(e.human_action)).length,
        risk_flags: events.filter((e) => Boolean(e.risk_flag)).length,
        unique_model_versions: Array.from(
          new Set(events.map((e) => e.model_version).filter((v) => Boolean(v)))
        ).sort(),
        contradictions_count: items.reduce((acc, i) => acc + (i.contradictions?.length ?? 0), 0)
      },
      brand: "CLOUD DYNASTY \u2014 TECHFILE BUILDER",
      redacted,
      manifest_root_hash: root_hash,
      hash_chain: chain,
      authenticity_note: "SHA-256 digests and hash chains verify packet integrity against tampering after generation. They do not constitute legal authenticity or signer identity without an external digital signature."
    };
  }
  buildSections(events, packet) {
    const now = (/* @__PURE__ */ new Date()).toISOString();
    const hasEvents = events.length > 0;
    const hasMeta = Boolean(this.systemName.trim()) && Boolean(this.provider.trim()) && Boolean(this.intendedPurpose.trim());
    const hasVersions = events.some((e) => Boolean(e.model_version));
    const hasOversight = events.some(
      (e) => Boolean(e.human_action) || e.category === "human_oversight" || e.category === "override"
    );
    const hasMetrics = events.some((e) => Object.keys(e.metrics).length > 0);
    const hasRiskSignals = events.some(
      (e) => Boolean(e.risk_flag) || e.category === "risk_signal" || e.category === "security"
    );
    const hasModelUpdates = events.some((e) => e.category === "model_update");
    const hasAuditLogs = events.some((e) => e.category === "audit");
    const sections = [];
    const s1Score = hasMeta ? hasEvents ? hasVersions ? 0.75 : 0.6 : 0.35 : 0.15;
    sections.push({
      section_id: "S1",
      annex_ref: "1. General description of the AI system" /* S1_GENERAL */,
      title: "1. General description of the AI system" /* S1_GENERAL */,
      content: this.sectionGeneral(events),
      evidence_refs: packet.items.filter((i) => i.category.includes("general") || i.category.includes("audit")).map((i) => i.item_id),
      completeness: s1Score,
      completeness_rationale: hasEvents ? "Derived from declared system metadata plus observed emitting components and model versions." : "Declared metadata present, but no runtime trace events were supplied.",
      provenance: hasEvents ? "detected" : "manual",
      gaps: [
        "Full user-interface screenshots and hardware photos require manual attachment.",
        "Interaction description with external hardware/software requires provider input."
      ],
      last_updated: now
    });
    const s2Score = hasEvents ? hasVersions && hasModelUpdates ? 0.45 : hasVersions ? 0.3 : 0.2 : 0;
    sections.push({
      section_id: "S2",
      annex_ref: "2. Detailed description of elements and development process" /* S2_DEVELOPMENT */,
      title: "2. Detailed description of elements and development process" /* S2_DEVELOPMENT */,
      content: this.sectionDevelopment(events),
      evidence_refs: packet.items.filter((i) => i.category === "lifecycle_change" || i.category === "operational_log").map((i) => i.item_id),
      completeness: s2Score,
      completeness_rationale: hasEvents ? "Runtime logs only reveal version strings and updates \u2014 design specs and training data sheets cannot be inferred from traces." : "No runtime trace evidence supplied.",
      provenance: hasEvents ? "inferred" : "missing",
      gaps: [
        "Full design specifications, training methodology and data sheets require provider input.",
        "Third-party model provenance must be supplied separately."
      ],
      last_updated: now
    });
    const s3Score = !hasEvents ? 0 : Math.min(
      0.85,
      0.35 + (hasOversight ? 0.25 : 0) + (hasAuditLogs ? 0.15 : 0) + (hasRiskSignals ? 0.1 : 0)
    );
    sections.push({
      section_id: "S3",
      annex_ref: "3. Monitoring, functioning and control" /* S3_MONITORING */,
      title: "3. Monitoring, functioning and control" /* S3_MONITORING */,
      content: this.sectionMonitoring(events),
      evidence_refs: packet.items.map((i) => i.item_id),
      completeness: Number(s3Score.toFixed(2)),
      completeness_rationale: hasEvents ? `Scored from presence of automatic logs (+35%), human oversight (+${hasOversight ? 25 : 0}%), audit snapshots (+${hasAuditLogs ? 15 : 0}%), and risk signals (+${hasRiskSignals ? 10 : 0}%).` : "No runtime trace events supplied to demonstrate automatic logging.",
      provenance: !hasEvents ? "missing" : hasOversight ? "detected" : "requires_verification",
      gaps: [
        "Detailed capability/limitation statements for specific demographic groups require additional analysis.",
        ...!hasOversight ? ["No human oversight actions were detected in the supplied traces."] : []
      ],
      last_updated: now
    });
    const s4Score = !hasEvents ? 0 : hasMetrics ? 0.65 : 0.1;
    sections.push({
      section_id: "S4",
      annex_ref: "4. Appropriateness of performance metrics" /* S4_METRICS */,
      title: "4. Appropriateness of performance metrics" /* S4_METRICS */,
      content: this.sectionMetrics(events),
      evidence_refs: packet.items.filter((i) => i.category === "performance_metric").map((i) => i.item_id),
      completeness: s4Score,
      completeness_rationale: hasMetrics ? "Numeric runtime metrics were observed; appropriateness justification still requires domain expert review." : "No numeric performance metrics were detected in the supplied traces.",
      provenance: !hasEvents ? "missing" : hasMetrics ? "detected" : "missing",
      gaps: ["Justification of metric choice relative to intended purpose must be validated by domain experts."],
      last_updated: now
    });
    const s5Score = !hasEvents ? 0 : hasRiskSignals ? 0.55 : 0.2;
    sections.push({
      section_id: "S5",
      annex_ref: "5. Risk management system (Article 9)" /* S5_RISK */,
      title: "5. Risk management system (Article 9)" /* S5_RISK */,
      content: this.sectionRisk(events),
      evidence_refs: packet.items.filter((i) => ["risk_signal", "security_event", "general_log"].includes(i.category)).map((i) => i.item_id),
      completeness: s5Score,
      completeness_rationale: hasRiskSignals ? "Operational risk/security signals were detected; full Article 9 risk management documentation must be supplied manually." : hasEvents ? "No explicit risk or security signals were detected in this batch \u2014 verify monitoring coverage." : "No runtime trace evidence supplied.",
      provenance: !hasEvents ? "missing" : hasRiskSignals ? "requires_verification" : "inferred",
      gaps: [
        "Full Article 9 risk management system description (identification, evaluation, mitigation, residual risk) requires dedicated risk documentation."
      ],
      last_updated: now
    });
    const s6Score = !hasEvents ? 0 : hasModelUpdates ? 0.65 : hasVersions ? 0.35 : 0.1;
    sections.push({
      section_id: "S6",
      annex_ref: "6. Lifecycle changes" /* S6_CHANGES */,
      title: "6. Lifecycle changes" /* S6_CHANGES */,
      content: this.sectionChanges(events),
      evidence_refs: packet.items.filter((i) => i.category === "lifecycle_change").map((i) => i.item_id),
      completeness: s6Score,
      completeness_rationale: hasModelUpdates ? "Lifecycle/update events recorded in traces; substantial modification impact assessments remain manual." : "No model update events recorded in this batch.",
      provenance: !hasEvents ? "missing" : hasModelUpdates ? "detected" : "inferred",
      gaps: ["Complete change log and impact assessment for substantial modifications required."],
      last_updated: now
    });
    sections.push({
      section_id: "S7",
      annex_ref: "7. Applied standards and specifications" /* S7_STANDARDS */,
      title: "7. Applied standards and specifications" /* S7_STANDARDS */,
      content: "Standards and technical specifications applied (to be completed by provider):\n- No harmonised standards can be proven from runtime traces alone.\n- Provider must list applied standards (e.g. ISO/IEC 23894, ISO/IEC 42001, sectoral norms) or describe alternative solutions meeting Chapter III Section 2 requirements.",
      evidence_refs: [],
      completeness: 0,
      completeness_rationale: "Requires explicit provider declaration of applied harmonised standards.",
      provenance: "missing",
      gaps: ["Provider declaration of applied standards is mandatory."],
      last_updated: now
    });
    sections.push({
      section_id: "S8",
      annex_ref: "8. EU declaration of conformity" /* S8_CONFORMITY */,
      title: "8. EU declaration of conformity" /* S8_CONFORMITY */,
      content: "EU Declaration of Conformity (Article 47) \u2013 to be issued by the provider after conformity assessment.\nThis technical file supports the declaration. The declaration itself is a separate legal instrument.",
      evidence_refs: [],
      completeness: 0,
      completeness_rationale: "Separate signed legal instrument outside the scope of runtime telemetry.",
      provenance: "missing",
      gaps: ["Signed EU Declaration of Conformity required."],
      last_updated: now
    });
    const s9Score = !hasEvents ? 0 : hasMetrics && hasOversight ? 0.5 : 0.25;
    sections.push({
      section_id: "S9",
      annex_ref: "9. Post-market monitoring plan" /* S9_POSTMARKET */,
      title: "9. Post-market monitoring plan" /* S9_POSTMARKET */,
      content: this.sectionPostmarket(),
      evidence_refs: packet.items.map((i) => i.item_id),
      completeness: s9Score,
      completeness_rationale: hasEvents ? "Operational logs provide telemetry inputs, but a formal Article 72 plan and authority reporting process require manual documentation." : "No runtime monitoring evidence supplied.",
      provenance: hasEvents ? "inferred" : "missing",
      gaps: ["Formal post-market monitoring plan (Article 72) and reporting procedures must be documented."],
      last_updated: now
    });
    return sections;
  }
  sectionGeneral(events) {
    const versionsSet = Array.from(
      new Set(events.map((e) => e.model_version).filter((v) => Boolean(v)))
    ).sort();
    const versions = versionsSet.length ? versionsSet : [this.systemVersion];
    const sources = Array.from(new Set(events.map((e) => e.source))).sort();
    return `System name: ${this.systemName}
Provider: ${this.provider}
Version(s) observed in traces: ${versions.join(", ")}
Intended purpose: ${this.intendedPurpose}

Components / services observed emitting traces: ${sources.join(", ") || "N/A"}

This section is partially auto-populated from runtime traces. Full description of interaction with external hardware/software, market forms, target hardware, UI description and deployer instructions must be completed by the provider.`;
  }
  sectionDevelopment(events) {
    const updates = events.filter((e) => e.category === "model_update");
    const versions = Array.from(
      new Set(events.map((e) => e.model_version).filter((v) => Boolean(v)))
    ).sort();
    return `Runtime traces provide limited insight into development process.

Model / component versions observed: ${versions.length ? versions.join(", ") : "none observed"}
Update / lifecycle events recorded: ${updates.length}

Provider must supply:
- Development methods and steps (including third-party pre-trained systems)
- Design specifications, algorithms, key design choices and trade-offs
- System architecture and computational resources
- Data requirements, training/validation/test datasets and governance
- Human oversight design measures (Article 14)
- Cybersecurity measures (Article 15)`;
  }
  sectionMonitoring(events) {
    const oversight = events.filter(
      (e) => Boolean(e.human_action) || e.category === "human_oversight"
    ).length;
    const errors = events.filter((e) => e.severity === "error" || e.severity === "critical").length;
    const risk = events.filter((e) => Boolean(e.risk_flag)).length;
    return `Automatic logging capability (Article 12): ${events.length} recorded events.
Human oversight actions observed: ${oversight}
Error / critical events: ${errors}
Risk signals raised: ${risk}

Logging capabilities support:
- Identification of situations that may present a risk (Article 79) or substantial modification
- Post-market monitoring (Article 72)
- Monitoring of system operation by deployers (Article 26)`;
  }
  sectionMetrics(events) {
    const allMetrics = /* @__PURE__ */ new Map();
    for (const e of events) {
      for (const [k, v] of Object.entries(e.metrics)) {
        const arr = allMetrics.get(k) ?? [];
        arr.push(v);
        allMetrics.set(k, arr);
      }
    }
    const lines = ["Observed runtime metrics (from traces):\n"];
    if (allMetrics.size === 0) {
      lines.push("No numeric performance metrics were present in the supplied traces.\n");
    } else {
      for (const k of Array.from(allMetrics.keys()).sort()) {
        const vals = allMetrics.get(k);
        const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
        const min = Math.min(...vals);
        const max = Math.max(...vals);
        lines.push(
          `- ${k}: n=${vals.length}, mean=${avg.toFixed(4)}, min=${min.toFixed(4)}, max=${max.toFixed(4)}`
        );
      }
    }
    lines.push(
      "\nProvider must declare the levels of accuracy and relevant accuracy metrics in the instructions for use (Article 15(3)) and justify their appropriateness for the intended purpose (Annex IV \xA74)."
    );
    return lines.join("\n");
  }
  sectionRisk(events) {
    const riskEvents = events.filter(
      (e) => Boolean(e.risk_flag) || ["risk_signal", "security", "error"].includes(e.category)
    );
    return `Risk-related events observed in period: ${riskEvents.length}

Runtime traces contribute to continuous risk monitoring. A complete Article 9 risk management system description must include:
- Known and reasonably foreseeable risks to health, safety and fundamental rights
- Risk estimation and evaluation
- Risk management measures and residual risk
- Testing and validation under real-world conditions
- Iterative update of the risk management system`;
  }
  sectionChanges(events) {
    const updates = events.filter((e) => e.category === "model_update");
    const versions = Array.from(
      new Set(events.map((e) => e.model_version).filter((v) => Boolean(v)))
    ).sort();
    return `Lifecycle / update events recorded: ${updates.length}
Versions observed: ${versions.join(", ") || "N/A"}

Provider must maintain a complete log of relevant changes made throughout the system lifecycle, including substantial modifications that may require a new conformity assessment.`;
  }
  sectionPostmarket() {
    return "Runtime traces and the generated evidence packet form a practical foundation for post-market monitoring (Article 72). Continuous collection of operational logs, performance metrics, human oversight actions and risk signals enables detection of performance drift, emerging risks and the need for corrective action.\n\nProvider / deployer must formalise the post-market monitoring plan, reporting channels to authorities, and retention of logs (minimum six months under Articles 19 and 26).";
  }
  summarizeMetrics(events) {
    const allM = /* @__PURE__ */ new Map();
    for (const e of events) {
      for (const [k, v] of Object.entries(e.metrics)) {
        const arr = allM.get(k) ?? [];
        arr.push(v);
        allM.set(k, arr);
      }
    }
    const result = {};
    for (const k of Array.from(allM.keys()).sort()) {
      const vs = allM.get(k);
      result[k] = {
        count: vs.length,
        mean: Number((vs.reduce((a, b) => a + b, 0) / vs.length).toFixed(6)),
        min: Math.min(...vs),
        max: Math.max(...vs)
      };
    }
    return result;
  }
};

// src/techfile/reports/helpers.ts
import { TextRun } from "docx";
var CD_MIDNIGHT = "#080F1D";
var CD_PLATINUM = "#AAB7C8";
var CD_GOLD = "#C8A96B";
var CD_BLUE = "#315D91";
var CD_BORDER = "#252F3D";
function escapeCsvCell(value) {
  let s = value === null || value === void 0 ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}
function toCsv(headers, rows) {
  const lines = [headers.map(escapeCsvCell).join(",")];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(","));
  }
  return lines.join("\r\n");
}
function parseBoldRuns(text, color, size = 20) {
  const parts = text.split(/(\*\*[^*]+\*\*)/g);
  return parts.filter((p) => p.length > 0).map((part) => {
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return new TextRun({
        text: part.slice(2, -2),
        bold: true,
        size,
        color,
        font: "Calibri"
      });
    }
    return new TextRun({ text: part, size, color, font: "Calibri" });
  });
}
function stampPdfHeadersAndFooters(doc, headerText, startPageIndex = 1, fontName = "Helvetica") {
  const range = doc.bufferedPageRange();
  const totalPages = range.count;
  for (let i = startPageIndex; i < totalPages; i += 1) {
    doc.switchToPage(range.start + i);
    const prevTop = doc.page.margins.top;
    const prevBottom = doc.page.margins.bottom;
    doc.page.margins.top = 0;
    doc.page.margins.bottom = 0;
    doc.font(fontName).fontSize(7.5).fillColor("#777777").text(headerText, 50, 24, {
      align: "right",
      width: doc.page.width - 100,
      lineBreak: false
    });
    doc.font(fontName).fontSize(7.5).fillColor("#777777").text(`Page ${i + 1} of ${totalPages}`, 50, doc.page.height - 32, {
      align: "center",
      width: doc.page.width - 100,
      lineBreak: false
    });
    doc.page.margins.top = prevTop;
    doc.page.margins.bottom = prevBottom;
  }
}

// src/techfile/reports/csv.ts
function buildEvidenceCsv(tf) {
  const items = tf.evidence_packet?.items ?? [];
  return toCsv(
    [
      "item_id",
      "title",
      "category",
      "provenance",
      "event_count",
      "articles",
      "annex_sections",
      "integrity_hash",
      "contradictions"
    ],
    items.map((item) => {
      const details = item.details;
      return [
        item.item_id,
        item.title,
        item.category,
        item.provenance ?? "inferred",
        item.total_source_events ?? details.count ?? item.source_events.length,
        item.articles.join("; "),
        item.annex_sections.join("; "),
        item.integrity_hash ?? "",
        (item.contradictions ?? []).join("; ")
      ];
    })
  );
}
function buildRisksCsv(risks) {
  return toCsv(
    [
      "risk_id",
      "title",
      "category",
      "provenance",
      "probability",
      "impact",
      "inherent_score",
      "severity",
      "residual_score",
      "status",
      "owner",
      "review_date",
      "mitigation",
      "source_event_ids"
    ],
    risks.map((r) => [
      r.risk_id,
      r.title,
      r.category,
      r.provenance,
      r.probability,
      r.impact,
      r.inherent_score,
      r.severity,
      r.residual_score ?? "",
      r.status,
      r.owner,
      r.review_date,
      r.mitigation,
      r.source_event_ids.join("; ")
    ])
  );
}
function buildGapsCsv(tf) {
  const rows = [];
  for (const sec of tf.sections) {
    const addressed = new Set(sec.addressed_gaps ?? []);
    if (sec.gaps.length === 0) {
      rows.push([
        sec.section_id,
        sec.title,
        Math.round(sec.completeness * 100),
        sec.provenance ?? "inferred",
        "no_gaps_flagged",
        ""
      ]);
    } else {
      for (const gap of sec.gaps) {
        rows.push([
          sec.section_id,
          sec.title,
          Math.round(sec.completeness * 100),
          sec.provenance ?? "inferred",
          addressed.has(gap) ? "addressed" : "open",
          gap
        ]);
      }
    }
  }
  return toCsv(
    ["section_id", "section_title", "completeness_pct", "provenance", "gap_status", "gap_description"],
    rows
  );
}

// src/techfile/reports/docx.ts
import {
  AlignmentType,
  BorderStyle,
  Document,
  Footer,
  Header,
  HeadingLevel,
  Packer,
  PageBreak,
  PageNumber,
  Paragraph,
  Table,
  TableCell,
  TableRow,
  TextRun as TextRun2,
  WidthType
} from "docx";
async function buildDocxBuffer(tf, risks, oversightNotes) {
  const ep = tf.evidence_packet;
  const goldHex = CD_GOLD.replace("#", "");
  const midnightHex = CD_MIDNIGHT.replace("#", "");
  const platinumHex = CD_PLATINUM.replace("#", "");
  const borderHex = CD_BORDER.replace("#", "");
  const totalGaps = tf.sections.reduce((acc, s) => acc + s.gaps.length, 0);
  const addressedGaps = tf.sections.reduce((acc, s) => acc + (s.addressed_gaps?.length ?? 0), 0);
  const cellBorders = {
    top: { style: BorderStyle.SINGLE, size: 4, color: borderHex },
    bottom: { style: BorderStyle.SINGLE, size: 4, color: borderHex },
    left: { style: BorderStyle.SINGLE, size: 4, color: borderHex },
    right: { style: BorderStyle.SINGLE, size: 4, color: borderHex }
  };
  const coverChildren = [
    new Paragraph({ spacing: { before: 1400 }, text: "" }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      children: [
        new TextRun2({ text: "CLOUD DYNASTY", bold: true, size: 28, color: goldHex, font: "Calibri" })
      ]
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { before: 180, after: 120 },
      children: [
        new TextRun2({ text: "TECHFILE BUILDER", bold: true, size: 52, color: midnightHex, font: "Calibri" })
      ]
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { after: 100 },
      children: [
        new TextRun2({
          text: "EU AI Act Technical Documentation & Audit Evidence Packet",
          size: 24,
          color: midnightHex,
          font: "Calibri"
        })
      ]
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { after: 800 },
      children: [
        new TextRun2({
          text: "Beyond Boundaries. Beyond Time.",
          italics: true,
          size: 20,
          color: goldHex,
          font: "Calibri"
        })
      ]
    }),
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      rows: [
        ["File ID", tf.file_id],
        ["AI System", tf.system_name],
        ["Version", tf.system_version],
        ["Provider", tf.provider],
        ["Intended Purpose", tf.intended_purpose],
        ["Generated (UTC)", tf.generated_at],
        ["Identifier Redaction", ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"],
        ["Annex IV Gaps Addressed", `${addressedGaps} / ${totalGaps}`],
        ["Manifest Root SHA-256", ep?.manifest_root_hash ?? "N/A"]
      ].map(
        ([k, v]) => new TableRow({
          children: [
            new TableCell({
              width: { size: 32, type: WidthType.PERCENTAGE },
              borders: cellBorders,
              children: [
                new Paragraph({
                  children: [new TextRun2({ text: k, bold: true, size: 19, color: midnightHex, font: "Calibri" })]
                })
              ]
            }),
            new TableCell({
              width: { size: 68, type: WidthType.PERCENTAGE },
              borders: cellBorders,
              children: [
                new Paragraph({
                  children: [new TextRun2({ text: String(v), size: 18, font: "Calibri" })]
                })
              ]
            })
          ]
        })
      )
    }),
    new Paragraph({ children: [new PageBreak()] })
  ];
  const bodyChildren = [
    new Paragraph({
      heading: HeadingLevel.HEADING_1,
      children: [
        new TextRun2({ text: "Contents", bold: true, size: 30, color: midnightHex, font: "Calibri" })
      ]
    }),
    ...[
      "1. Executive Summary & Evidence Packet",
      "2. Annex IV Technical Documentation (Sections S1\u2013S9)",
      ...risks.length > 0 ? ["3. AI Risk Register Appendix"] : [],
      ...Object.values(oversightNotes).some((v) => v?.trim()) ? ["4. Human Oversight Reviewer Notes"] : [],
      "Disclaimer & Authenticity Notice"
    ].map(
      (line) => new Paragraph({
        spacing: { after: 80 },
        children: [new TextRun2({ text: line, size: 21, color: midnightHex, font: "Calibri" })]
      })
    ),
    new Paragraph({ text: "" })
  ];
  if (ep) {
    const stats = ep.summary_stats;
    bodyChildren.push(
      new Paragraph({
        heading: HeadingLevel.HEADING_1,
        children: [
          new TextRun2({
            text: "Executive Summary & Evidence Packet",
            bold: true,
            size: 28,
            color: midnightHex,
            font: "Calibri"
          })
        ]
      }),
      new Paragraph({
        spacing: { after: 140 },
        children: [
          new TextRun2({
            text: `Packet ID: ${ep.packet_id} \xB7 Events: ${String(stats.total_events ?? 0)} \xB7 Groups: ${ep.items.length} \xB7 Oversight actions: ${String(stats.oversight_actions ?? 0)} \xB7 Risk flags: ${String(stats.risk_flags ?? 0)}`,
            size: 20,
            font: "Calibri"
          })
        ]
      })
    );
    for (const item of ep.items) {
      bodyChildren.push(
        new Paragraph({
          heading: HeadingLevel.HEADING_2,
          children: [new TextRun2({ text: item.title, bold: true, size: 23, color: goldHex, font: "Calibri" })]
        }),
        new Paragraph({
          children: parseBoldRuns(
            `**ID:** ${item.item_id} \xB7 **Provenance:** ${item.provenance ?? "inferred"} \xB7 **Category:** ${item.category}`,
            midnightHex,
            19
          )
        }),
        new Paragraph({
          children: parseBoldRuns(`**Articles:** ${item.articles.join(", ")}`, midnightHex, 19)
        }),
        new Paragraph({
          children: parseBoldRuns(`**Annex IV:** ${item.annex_sections.join(", ")}`, midnightHex, 19)
        }),
        new Paragraph({
          children: [new TextRun2({ text: item.summary, size: 19, font: "Calibri" })]
        }),
        new Paragraph({
          spacing: { after: 120 },
          children: [
            new TextRun2({
              text: `SHA-256: ${item.integrity_hash ?? ""}`,
              italics: true,
              size: 16,
              color: platinumHex,
              font: "Calibri"
            })
          ]
        })
      );
    }
  }
  bodyChildren.push(
    new Paragraph({ children: [new PageBreak()] }),
    new Paragraph({
      heading: HeadingLevel.HEADING_1,
      children: [
        new TextRun2({
          text: "Annex IV Technical Documentation",
          bold: true,
          size: 28,
          color: midnightHex,
          font: "Calibri"
        })
      ]
    })
  );
  for (const sec of tf.sections) {
    bodyChildren.push(
      new Paragraph({
        heading: HeadingLevel.HEADING_2,
        children: [new TextRun2({ text: sec.title, bold: true, size: 23, color: goldHex, font: "Calibri" })]
      }),
      new Paragraph({
        spacing: { after: 60 },
        children: [
          new TextRun2({
            text: `Evidence-driven completeness: ${(sec.completeness * 100).toFixed(0)}% \xB7 Provenance: ${sec.provenance ?? "inferred"}`,
            italics: true,
            size: 18,
            color: platinumHex,
            font: "Calibri"
          })
        ]
      })
    );
    if (sec.gaps.length > 0) {
      const addressed = new Set(sec.addressed_gaps ?? []);
      for (const g of sec.gaps) {
        bodyChildren.push(
          new Paragraph({
            bullet: { level: 0 },
            children: parseBoldRuns(
              `**[${addressed.has(g) ? "Addressed" : "Open"}]** ${g}`,
              midnightHex,
              19
            )
          })
        );
      }
    }
    for (const line of sec.content.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (trimmed.startsWith("- ")) {
        bodyChildren.push(
          new Paragraph({
            bullet: { level: 0 },
            children: parseBoldRuns(trimmed.slice(2), void 0, 19)
          })
        );
      } else {
        bodyChildren.push(
          new Paragraph({
            spacing: { after: 60 },
            children: parseBoldRuns(trimmed, void 0, 19)
          })
        );
      }
    }
    if (sec.reviewer_notes && sec.reviewer_notes.trim()) {
      bodyChildren.push(
        new Paragraph({
          spacing: { before: 80, after: 120 },
          children: parseBoldRuns(`**Provider / Reviewer Narrative:** ${sec.reviewer_notes.trim()}`, midnightHex, 19)
        })
      );
    }
  }
  if (risks.length > 0) {
    bodyChildren.push(
      new Paragraph({ children: [new PageBreak()] }),
      new Paragraph({
        heading: HeadingLevel.HEADING_1,
        children: [
          new TextRun2({ text: "AI Risk Register Appendix", bold: true, size: 28, color: midnightHex, font: "Calibri" })
        ]
      }),
      new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        rows: [
          new TableRow({
            children: ["ID", "Risk", "Score", "Severity", "Residual", "Status", "Owner"].map(
              (h) => new TableCell({
                borders: cellBorders,
                children: [
                  new Paragraph({
                    children: [new TextRun2({ text: h, bold: true, size: 17, color: midnightHex, font: "Calibri" })]
                  })
                ]
              })
            )
          }),
          ...risks.map(
            (r) => new TableRow({
              children: [
                r.risk_id,
                r.title,
                String(r.inherent_score),
                r.severity,
                r.residual_score !== null && r.residual_score !== void 0 ? String(r.residual_score) : "unset",
                r.status,
                r.owner
              ].map(
                (val) => new TableCell({
                  borders: cellBorders,
                  children: [
                    new Paragraph({
                      children: [new TextRun2({ text: val, size: 16, font: "Calibri" })]
                    })
                  ]
                })
              )
            })
          )
        ]
      })
    );
  }
  const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
  if (noteEntries.length > 0) {
    bodyChildren.push(
      new Paragraph({
        heading: HeadingLevel.HEADING_1,
        children: [
          new TextRun2({ text: "Human Oversight Reviewer Notes", bold: true, size: 28, color: midnightHex, font: "Calibri" })
        ]
      }),
      ...noteEntries.map(
        ([evId, note]) => new Paragraph({
          bullet: { level: 0 },
          children: parseBoldRuns(`**${evId}:** ${note.trim()}`, midnightHex, 19)
        })
      )
    );
  }
  bodyChildren.push(
    new Paragraph({
      heading: HeadingLevel.HEADING_1,
      children: [new TextRun2({ text: "Disclaimer", bold: true, size: 28, color: midnightHex, font: "Calibri" })]
    }),
    new Paragraph({
      children: [
        new TextRun2({
          text: "This technical file is generated by TECHFILE BUILDER (Cloud Dynasty) from runtime traces. It provides a structured, audit-oriented starting point for EU AI Act Article 11 / Annex IV documentation. It does not constitute a complete conformity assessment, legal advice, or a signed EU Declaration of Conformity. SHA-256 hashes verify content integrity and do not establish legal authenticity without an external digital signature.",
          size: 19,
          font: "Calibri"
        })
      ]
    })
  );
  const doc = new Document({
    title: `Technical File \u2014 ${tf.system_name}`,
    creator: "Cloud Dynasty TECHFILE BUILDER",
    description: `EU AI Act Technical File (${tf.file_id})`,
    sections: [
      {
        properties: {},
        children: coverChildren
      },
      {
        headers: {
          default: new Header({
            children: [
              new Paragraph({
                alignment: AlignmentType.RIGHT,
                children: [
                  new TextRun2({
                    text: `CLOUD DYNASTY \xB7 ${tf.system_name} (${tf.file_id})`,
                    size: 15,
                    color: platinumHex,
                    font: "Calibri"
                  })
                ]
              })
            ]
          })
        },
        footers: {
          default: new Footer({
            children: [
              new Paragraph({
                alignment: AlignmentType.CENTER,
                children: [
                  new TextRun2({ text: "Page ", size: 15, color: platinumHex, font: "Calibri" }),
                  new TextRun2({
                    children: [PageNumber.CURRENT],
                    size: 15,
                    color: platinumHex,
                    font: "Calibri"
                  }),
                  new TextRun2({ text: " of ", size: 15, color: platinumHex, font: "Calibri" }),
                  new TextRun2({
                    children: [PageNumber.TOTAL_PAGES],
                    size: 15,
                    color: platinumHex,
                    font: "Calibri"
                  })
                ]
              })
            ]
          })
        },
        children: bodyChildren
      }
    ]
  });
  return Packer.toBuffer(doc);
}

// src/techfile/reports/json.ts
function buildJson(tf, risks, oversightNotes) {
  return JSON.stringify(
    {
      ...tf,
      ...risks.length > 0 ? { risk_register: risks } : {},
      ...Object.keys(oversightNotes).length > 0 ? { oversight_notes: oversightNotes } : {}
    },
    null,
    2
  );
}

// src/techfile/reports/markdown.ts
function buildMarkdown(tf, risks, oversightNotes) {
  const ep = tf.evidence_packet;
  const totalGaps = tf.sections.reduce((acc, s) => acc + s.gaps.length, 0);
  const addressedGaps = tf.sections.reduce((acc, s) => acc + (s.addressed_gaps?.length ?? 0), 0);
  const lines = [
    `# TECHNICAL FILE \u2014 ${tf.system_name}`,
    "",
    "**CLOUD DYNASTY \xB7 TECHFILE BUILDER**",
    "*Beyond Boundaries. Beyond Time.*",
    "",
    "## Table of Contents",
    "- [Executive Summary](#executive-summary)",
    "- [Evidence Packet Summary](#evidence-packet-summary)",
    "- [Annex IV Technical Documentation Sections](#annex-iv-technical-documentation-sections)",
    ...risks.length > 0 ? ["- [Risk Register Appendix](#risk-register-appendix)"] : [],
    ...Object.keys(oversightNotes).some((k) => oversightNotes[k]?.trim()) ? ["- [Human Oversight Reviewer Notes](#human-oversight-reviewer-notes)"] : [],
    "- [Disclaimer](#disclaimer)",
    "",
    "---",
    "",
    "## Executive Summary",
    "",
    "| Field | Value |",
    "|-------|-------|",
    `| File ID | \`${tf.file_id}\` |`,
    `| System | ${tf.system_name} |`,
    `| Version | ${tf.system_version} |`,
    `| Provider | ${tf.provider} |`,
    `| Intended purpose | ${tf.intended_purpose} |`,
    `| Generated (UTC) | ${tf.generated_at} |`,
    `| Identifier redaction | ${ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"} |`,
    `| Documentation gaps addressed | ${addressedGaps} / ${totalGaps} |`,
    `| Manifest Root SHA-256 | \`${ep?.manifest_root_hash ?? "N/A"}\` |`,
    "",
    "## Evidence Packet Summary",
    ""
  ];
  if (ep) {
    const stats = ep.summary_stats;
    lines.push(
      `- **Packet ID:** \`${ep.packet_id}\``,
      `- **Period:** ${ep.period_start ?? "N/A"} \u2192 ${ep.period_end ?? "N/A"}`,
      `- **Evidence items:** ${ep.items.length}`,
      `- **Total events processed:** ${String(stats.total_events ?? 0)}`,
      `- **Oversight actions:** ${String(stats.oversight_actions ?? 0)}`,
      `- **Risk flags:** ${String(stats.risk_flags ?? 0)}`,
      "",
      "### Evidence Items",
      ""
    );
    for (const item of ep.items) {
      lines.push(
        `#### ${item.title}`,
        `- **ID:** \`${item.item_id}\``,
        `- **Provenance:** ${item.provenance ?? "inferred"}`,
        `- **Category:** ${item.category}`,
        `- **Articles:** ${item.articles.join(", ")}`,
        `- **Annex sections:** ${item.annex_sections.join(", ")}`,
        `- **Summary:** ${item.summary}`,
        `- **Integrity SHA-256:** \`${item.integrity_hash ?? ""}\``,
        ""
      );
    }
  }
  lines.push("## Annex IV Technical Documentation Sections", "");
  for (const sec of tf.sections) {
    lines.push(
      `### ${sec.title}`,
      `**Completeness (evidence-driven):** ${(sec.completeness * 100).toFixed(0)}% \xB7 **Provenance:** ${sec.provenance ?? "inferred"}`
    );
    if (sec.gaps.length > 0) {
      const addressed = new Set(sec.addressed_gaps ?? []);
      lines.push("**Gaps:**");
      for (const g of sec.gaps) {
        lines.push(`- [${addressed.has(g) ? "x" : " "}] ${g}`);
      }
    }
    lines.push("", sec.content);
    if (sec.reviewer_notes && sec.reviewer_notes.trim()) {
      lines.push("", "**Provider / Reviewer Narrative:**", sec.reviewer_notes.trim());
    }
    lines.push("", "---", "");
  }
  if (risks.length > 0) {
    lines.push(
      "## Risk Register Appendix",
      "",
      "| ID | Title | Inherent Score | Severity | Residual | Status | Owner | Review Date |",
      "|----|-------|----------------|----------|----------|--------|-------|-------------|",
      ...risks.map(
        (r) => `| ${r.risk_id} | ${r.title.replace(/\|/g, "\\|")} | ${r.inherent_score} | ${r.severity} | ${r.residual_score ?? "unset"} | ${r.status} | ${r.owner} | ${r.review_date} |`
      ),
      ""
    );
  }
  const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
  if (noteEntries.length > 0) {
    lines.push("## Human Oversight Reviewer Notes", "");
    for (const [evId, note] of noteEntries) {
      lines.push(`- **${evId}:** ${note.trim()}`);
    }
    lines.push("");
  }
  lines.push(
    "## Disclaimer",
    "",
    "This technical file is generated by **TECHFILE BUILDER** (Cloud Dynasty) from runtime traces. It provides a structured, audit-oriented starting point for EU AI Act Article 11 / Annex IV documentation. It does **not** constitute a complete conformity assessment, legal advice, or a signed EU Declaration of Conformity. Provider and deployer remain responsible for completing all mandatory elements, obtaining required assessments, and ensuring ongoing compliance.",
    "",
    `*Report snapshot timestamp: ${tf.generated_at}*`,
    "",
    "**CLOUD DYNASTY** \u2014 Built on Vision. United by Purpose. Defined by Infinity."
  );
  return lines.join("\n");
}

// src/techfile/reports/pdf.ts
import PDFDocument from "pdfkit";
async function buildPdfBuffer(tf, risks, oversightNotes) {
  return new Promise((resolve, reject) => {
    const ep = tf.evidence_packet;
    const doc = new PDFDocument({
      size: "A4",
      bufferPages: true,
      margins: { top: 52, bottom: 52, left: 50, right: 50 },
      info: {
        Title: `Technical File \u2014 ${tf.system_name}`,
        Author: "Cloud Dynasty TECHFILE BUILDER",
        Subject: `EU AI Act Technical Documentation (${tf.file_id})`
      }
    });
    const chunks = [];
    doc.on("data", (chunk) => chunks.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
    const totalGaps = tf.sections.reduce((acc, s) => acc + s.gaps.length, 0);
    const addressedGaps = tf.sections.reduce((acc, s) => acc + (s.addressed_gaps?.length ?? 0), 0);
    const tocEntries = [];
    const recordPage = (label) => {
      const range = doc.bufferedPageRange();
      tocEntries.push({ label, page: range.start + range.count });
    };
    doc.rect(0, 0, doc.page.width, 14).fill(CD_GOLD);
    doc.moveDown(7);
    doc.font("Helvetica-Bold").fontSize(11).fillColor(CD_GOLD).text("CLOUD DYNASTY", {
      align: "center",
      characterSpacing: 2
    });
    doc.moveDown(0.8);
    doc.font("Helvetica-Bold").fontSize(30).fillColor(CD_MIDNIGHT).text("TECHFILE BUILDER", {
      align: "center"
    });
    doc.moveDown(0.4);
    doc.font("Helvetica").fontSize(12).fillColor(CD_BLUE).text("EU AI Act Technical File & Audit Evidence Packet", { align: "center" });
    doc.moveDown(0.4);
    doc.font("Helvetica-Oblique").fontSize(10).fillColor(CD_GOLD).text("Beyond Boundaries. Beyond Time.", { align: "center" });
    doc.moveDown(2.5);
    doc.moveTo(90, doc.y).lineTo(doc.page.width - 90, doc.y).lineWidth(1).strokeColor(CD_GOLD).stroke();
    doc.moveDown(1.8);
    const coverMeta = [
      ["File ID", tf.file_id],
      ["AI System", tf.system_name],
      ["System Version", tf.system_version],
      ["Provider", tf.provider],
      ["Intended Purpose", tf.intended_purpose.slice(0, 180)],
      ["Generated (UTC)", tf.generated_at],
      ["Identifier Redaction", ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"],
      ["Documentation Gaps", `${addressedGaps} addressed / ${totalGaps} total`],
      ["Manifest Root SHA-256", ep?.manifest_root_hash ?? "N/A"]
    ];
    for (const [label, value] of coverMeta) {
      doc.font("Helvetica-Bold").fontSize(9.5).fillColor(CD_GOLD).text(`${label}: `, 65, doc.y, { continued: true, width: doc.page.width - 130 }).font("Helvetica").fillColor("#1a1a1a").text(String(value));
      doc.moveDown(0.4);
    }
    doc.font("Helvetica").fontSize(8).fillColor("#666666").text(
      "Cloud Dynasty \u2014 Built on Vision. United by Purpose. Defined by Infinity.",
      50,
      doc.page.height - 70,
      { align: "center", width: doc.page.width - 100 }
    );
    doc.addPage();
    const tocPageIndex = doc.bufferedPageRange().start + doc.bufferedPageRange().count - 1;
    doc.font("Helvetica-Bold").fontSize(16).fillColor(CD_MIDNIGHT).text("Table of Contents");
    doc.moveDown(0.4);
    doc.moveTo(50, doc.y).lineTo(545, doc.y).lineWidth(0.75).strokeColor(CD_GOLD).stroke();
    doc.moveDown(0.8);
    const tocBodyY = doc.y;
    doc.y = tocBodyY + 180;
    recordPage("Executive Summary & Evidence Packet");
    doc.font("Helvetica-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Executive Summary & Evidence Packet");
    doc.moveDown(0.3);
    if (ep) {
      const stats = ep.summary_stats;
      doc.font("Helvetica").fontSize(9.5).fillColor("#1a1a1a").text(
        `Packet ID: ${ep.packet_id} \xB7 Total Events: ${String(stats.total_events ?? 0)} \xB7 Evidence Groups: ${ep.items.length} \xB7 Oversight Actions: ${String(stats.oversight_actions ?? 0)} \xB7 Risk Flags: ${String(stats.risk_flags ?? 0)}`
      );
      doc.moveDown(0.5);
      for (const item of ep.items) {
        doc.font("Helvetica-Bold").fontSize(10.5).fillColor(CD_GOLD).text(item.title);
        doc.font("Helvetica").fontSize(8.5).fillColor("#1a1a1a").text(`ID: ${item.item_id} \xB7 Provenance: ${item.provenance ?? "inferred"} \xB7 Category: ${item.category}`).text(`Articles: ${item.articles.join(", ")}`).text(`Annex IV: ${item.annex_sections.join(", ")}`).text(item.summary).font("Helvetica-Oblique").fontSize(7.5).fillColor("#555555").text(`SHA-256: ${item.integrity_hash ?? ""}`);
        doc.moveDown(0.45);
      }
    }
    doc.addPage();
    recordPage("Annex IV Technical Documentation (S1\u2013S9)");
    doc.font("Helvetica-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Annex IV Technical Documentation");
    doc.moveDown(0.4);
    for (const sec of tf.sections) {
      doc.font("Helvetica-Bold").fontSize(11).fillColor(CD_GOLD).text(sec.title);
      doc.font("Helvetica").fontSize(8).fillColor("#555555").text(
        `Evidence-driven completeness: ${(sec.completeness * 100).toFixed(0)}% \xB7 Provenance: ${sec.provenance ?? "inferred"}`
      );
      if (sec.gaps.length > 0) {
        const addressed = new Set(sec.addressed_gaps ?? []);
        doc.font("Helvetica-Bold").fontSize(8).fillColor("#555555").text("Gaps: ", { continued: true }).font("Helvetica").text(
          sec.gaps.map((g) => `${addressed.has(g) ? "[Addressed] " : "[Open] "}${g}`).join("; ")
        );
      }
      doc.moveDown(0.2);
      for (const para of sec.content.split("\n")) {
        if (para.trim()) {
          doc.font("Helvetica").fontSize(9).fillColor("#1a1a1a").text(para.trim().replace(/\*\*/g, ""));
        }
      }
      if (sec.reviewer_notes && sec.reviewer_notes.trim()) {
        doc.moveDown(0.2);
        doc.font("Helvetica-Bold").fontSize(8.5).fillColor(CD_MIDNIGHT).text("Provider / Reviewer Narrative: ", { continued: true }).font("Helvetica").fillColor("#1a1a1a").text(sec.reviewer_notes.trim());
      }
      doc.moveDown(0.5);
    }
    if (risks.length > 0) {
      doc.addPage();
      recordPage("AI Risk Register Appendix");
      doc.font("Helvetica-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("AI Risk Register Appendix");
      doc.moveDown(0.4);
      for (const r of risks) {
        doc.font("Helvetica-Bold").fontSize(10).fillColor(CD_GOLD).text(`${r.risk_id} \u2014 ${r.title}`);
        doc.font("Helvetica").fontSize(8.5).fillColor("#1a1a1a").text(
          `Severity: ${r.severity} (Score: ${r.inherent_score}, P${r.probability}\xD7I${r.impact}) \xB7 Residual: ${r.residual_score ?? "unset"} \xB7 Status: ${r.status} \xB7 Owner: ${r.owner} \xB7 Review: ${r.review_date}`
        );
        if (r.mitigation?.trim()) {
          doc.text(`Mitigation: ${r.mitigation.trim()}`);
        }
        doc.moveDown(0.35);
      }
    }
    const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
    if (noteEntries.length > 0) {
      recordPage("Human Oversight Reviewer Notes");
      doc.moveDown(0.6);
      doc.font("Helvetica-Bold").fontSize(13).fillColor(CD_MIDNIGHT).text("Human Oversight Reviewer Notes");
      doc.moveDown(0.3);
      for (const [evId, note] of noteEntries) {
        doc.font("Helvetica-Bold").fontSize(8.5).fillColor(CD_GOLD).text(`${evId}: `, { continued: true }).font("Helvetica").fillColor("#1a1a1a").text(note.trim());
      }
    }
    doc.moveDown(0.8);
    recordPage("Disclaimer & Authenticity Notice");
    doc.moveTo(50, doc.y).lineTo(545, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
    doc.moveDown(0.5);
    doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Disclaimer & Authenticity Notice");
    doc.moveDown(0.2);
    doc.font("Helvetica").fontSize(8.5).fillColor("#1a1a1a").text(
      "This technical file is generated by TECHFILE BUILDER (Cloud Dynasty) from runtime traces. It provides a structured, audit-oriented starting point for EU AI Act Article 11 / Annex IV documentation. It does not constitute a complete conformity assessment, legal advice, or a signed EU Declaration of Conformity. SHA-256 digests and hash chains verify content integrity and do not prove legal authenticity without an external digital signature."
    );
    doc.switchToPage(tocPageIndex);
    let curY = tocBodyY;
    for (const entry of tocEntries) {
      doc.font("Helvetica").fontSize(10).fillColor(CD_MIDNIGHT).text(entry.label, 55, curY, {
        width: 420,
        lineBreak: false
      });
      doc.font("Helvetica-Bold").fontSize(10).fillColor(CD_GOLD).text(String(entry.page), 485, curY, { width: 55, align: "right", lineBreak: false });
      curY += 20;
    }
    stampPdfHeadersAndFooters(doc, `CLOUD DYNASTY \xB7 ${tf.system_name} (${tf.file_id})`, 1);
    doc.end();
  });
}

// src/techfile/reports/pdfa.ts
import fs2 from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import PDFDocument2 from "pdfkit";
var MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
function bundledFontCandidates(filename) {
  return [
    path.resolve(process.cwd(), "assets/fonts", filename),
    path.resolve(MODULE_DIR, "../../../assets/fonts", filename),
    path.resolve(MODULE_DIR, "../../assets/fonts", filename),
    path.resolve(MODULE_DIR, "../assets/fonts", filename),
    path.resolve(MODULE_DIR, "assets/fonts", filename)
  ];
}
var FONT_REGULAR_CANDIDATES = [
  ...bundledFontCandidates("DejaVuSans.ttf"),
  "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
  "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
  "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
  "/System/Library/Fonts/Supplemental/Arial.ttf",
  "C:\\Windows\\Fonts\\arial.ttf"
];
var FONT_BOLD_CANDIDATES = [
  ...bundledFontCandidates("DejaVuSans-Bold.ttf"),
  "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
  "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
  "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
  "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
  "C:\\Windows\\Fonts\\arialbd.ttf"
];
var FONT_ITALIC_CANDIDATES = [
  ...bundledFontCandidates("DejaVuSans.ttf"),
  "/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf",
  "/usr/share/fonts/liberation/LiberationSans-Italic.ttf",
  "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
  "/System/Library/Fonts/Supplemental/Arial Italic.ttf",
  "C:\\Windows\\Fonts\\ariali.ttf"
];
function firstExistingPath(candidates) {
  for (const p of candidates) {
    if (p && p.trim() && fs2.existsSync(p.trim())) {
      return p.trim();
    }
  }
  return null;
}
function resolvePdfAEmbeddedFonts() {
  const regularPath = firstExistingPath([
    process.env.TECHFILE_PDFA_FONT_REGULAR,
    ...FONT_REGULAR_CANDIDATES
  ]);
  if (!regularPath) {
    throw new Error(
      "Strict ISO PDF/A-2b requires an embedded TrueType font (.ttf), but no regular TrueType font was found. Set TECHFILE_PDFA_FONT_REGULAR."
    );
  }
  const boldPath = firstExistingPath([process.env.TECHFILE_PDFA_FONT_BOLD, ...FONT_BOLD_CANDIDATES]) ?? regularPath;
  const italicPath = firstExistingPath([process.env.TECHFILE_PDFA_FONT_ITALIC, ...FONT_ITALIC_CANDIDATES]) ?? regularPath;
  return { regularPath, boldPath, italicPath };
}
async function buildPdfABuffer(tf, risks, oversightNotes) {
  const fonts = resolvePdfAEmbeddedFonts();
  const parsedDate = tf.generated_at ? new Date(tf.generated_at) : /* @__PURE__ */ new Date();
  const docDate = Number.isNaN(parsedDate.getTime()) ? /* @__PURE__ */ new Date() : parsedDate;
  return new Promise((resolve, reject) => {
    const ep = tf.evidence_packet;
    const options = {
      size: "A4",
      pdfVersion: "1.7",
      subset: "PDF/A-2b",
      bufferPages: true,
      margins: { top: 54, bottom: 54, left: 50, right: 50 },
      info: {
        Title: `Technical File (ISO 19005-2 PDF/A-2b) \u2014 ${tf.system_name}`,
        Author: "Cloud Dynasty TECHFILE BUILDER",
        Subject: `EU AI Act Annex IV Archival Export (${tf.file_id}) \xB7 Manifest Root SHA-256: ${ep?.manifest_root_hash ?? "N/A"}`,
        Keywords: "EU AI Act, Annex IV, PDF/A-2b, ISO 19005-2, Cloud Dynasty, Technical File",
        Creator: "Cloud Dynasty TECHFILE BUILDER v2.1.0",
        Producer: "PDFKit 0.21 (ISO 19005-2 PDF/A-2b + Embedded sRGB ICC)",
        CreationDate: docDate,
        ModDate: docDate
      }
    };
    const doc = new PDFDocument2(options);
    doc.registerFont("PDFA-Regular", fonts.regularPath);
    doc.registerFont("PDFA-Bold", fonts.boldPath);
    doc.registerFont("PDFA-Italic", fonts.italicPath);
    doc.font("PDFA-Regular");
    const chunks = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
    doc.rect(0, 0, doc.page.width, 12).fill(CD_GOLD);
    doc.moveDown(3);
    doc.font("PDFA-Bold").fontSize(9).fillColor(CD_GOLD).text("CLOUD DYNASTY \xB7 ARCHIVAL RECORD", {
      align: "center",
      characterSpacing: 2
    });
    doc.moveDown(0.5);
    doc.font("PDFA-Bold").fontSize(24).fillColor(CD_MIDNIGHT).text("TECHFILE BUILDER", { align: "center" });
    doc.moveDown(0.25);
    doc.font("PDFA-Regular").fontSize(11).fillColor(CD_BLUE).text("EU AI Act Annex IV Technical File \u2014 ISO 19005-2 PDF/A-2b", { align: "center" });
    doc.moveDown(1.5);
    doc.moveTo(75, doc.y).lineTo(doc.page.width - 75, doc.y).lineWidth(0.75).strokeColor(CD_GOLD).stroke();
    doc.moveDown(1.2);
    const metaRows = [
      ["File ID", tf.file_id],
      ["AI System", `${tf.system_name} v${tf.system_version}`],
      ["Provider", tf.provider],
      ["Generated (UTC)", tf.generated_at],
      ["Archival Standard", "ISO 19005-2 PDF/A-2b (Embedded sRGB ICC + Subsetted TrueType Fonts)"],
      ["Identifier Redaction", ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"],
      ["Manifest Root SHA-256", ep?.manifest_root_hash ?? "N/A"]
    ];
    for (const [k, v] of metaRows) {
      doc.font("PDFA-Bold").fontSize(9).fillColor(CD_GOLD).text(`${k}: `, 60, doc.y, { continued: true, width: doc.page.width - 120 }).font("PDFA-Regular").fillColor("#111827").text(v);
      doc.moveDown(0.35);
    }
    doc.moveDown(1.5);
    doc.font("PDFA-Italic").fontSize(8).fillColor("#4b5563").text(
      "Archival Conformance Scope: This artifact embeds an sRGB IEC61966-2.1 ICC OutputIntent (GTS_PDFA1), uncompressed XMP PDF/A-2b identification metadata, trailer file ID, opaque color operations, and subsetted TrueType font programs.",
      60,
      doc.y,
      { width: doc.page.width - 120 }
    );
    doc.addPage();
    doc.font("PDFA-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Annex IV Technical Documentation");
    doc.moveDown(0.4);
    for (const sec of tf.sections) {
      doc.font("PDFA-Bold").fontSize(10.5).fillColor(CD_GOLD).text(sec.title);
      doc.font("PDFA-Regular").fontSize(8).fillColor("#4b5563").text(`Completeness: ${(sec.completeness * 100).toFixed(0)}% \xB7 Provenance: ${sec.provenance ?? "inferred"}`);
      doc.moveDown(0.15);
      for (const line of sec.content.split("\n")) {
        if (line.trim()) {
          doc.font("PDFA-Regular").fontSize(8.5).fillColor("#111827").text(line.trim().replace(/\*\*/g, ""));
        }
      }
      if (sec.reviewer_notes?.trim()) {
        doc.font("PDFA-Bold").fontSize(8).fillColor(CD_MIDNIGHT).text("Reviewer Narrative: ", { continued: true }).font("PDFA-Regular").text(sec.reviewer_notes.trim());
      }
      doc.moveDown(0.45);
    }
    if (risks.length > 0) {
      doc.addPage();
      doc.font("PDFA-Bold").fontSize(14).fillColor(CD_MIDNIGHT).text("Risk Register Snapshot");
      doc.moveDown(0.35);
      for (const r of risks) {
        doc.font("PDFA-Bold").fontSize(9.5).fillColor(CD_GOLD).text(`${r.risk_id} \u2014 ${r.title}`);
        doc.font("PDFA-Regular").fontSize(8).fillColor("#111827").text(
          `P${r.probability}\xD7I${r.impact} = ${r.inherent_score} (${r.severity}) \xB7 Residual: ${r.residual_score ?? "unset"} \xB7 Status: ${r.status} \xB7 Owner: ${r.owner}`
        );
        doc.moveDown(0.25);
      }
    }
    const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
    if (noteEntries.length > 0) {
      doc.moveDown(0.6);
      doc.font("PDFA-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Oversight Log");
      doc.moveDown(0.2);
      for (const [evId, note] of noteEntries) {
        doc.font("PDFA-Bold").fontSize(8).fillColor(CD_GOLD).text(`${evId}: `, { continued: true }).font("PDFA-Regular").fillColor("#111827").text(note.trim());
      }
    }
    doc.moveDown(0.6);
    doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
    doc.moveDown(0.3);
    doc.font("PDFA-Regular").fontSize(7.5).fillColor("#4b5563").text(
      "Generated by Cloud Dynasty TECHFILE BUILDER. Not legal advice or a signed EU Declaration of Conformity."
    );
    stampPdfHeadersAndFooters(
      doc,
      `CLOUD DYNASTY \xB7 ISO PDF/A-2b \xB7 ${tf.file_id}`,
      1,
      "PDFA-Regular"
    );
    doc.end();
  });
}

// src/techfile/reports/presets.ts
import PDFDocument3 from "pdfkit";
function createPdfShell(title, subject) {
  const doc = new PDFDocument3({
    size: "A4",
    bufferPages: true,
    margins: { top: 52, bottom: 52, left: 50, right: 50 },
    info: {
      Title: title,
      Author: "Cloud Dynasty TECHFILE BUILDER",
      Subject: subject
    }
  });
  const chunks = [];
  const done = new Promise((resolve, reject) => {
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
  });
  return { doc, done };
}
function renderPresetHeader(doc, kicker, title, subtitle) {
  doc.rect(0, 0, doc.page.width, 10).fill(CD_GOLD);
  doc.font("Helvetica-Bold").fontSize(8.5).fillColor(CD_GOLD).text(kicker, { characterSpacing: 1.5 });
  doc.moveDown(0.3);
  doc.font("Helvetica-Bold").fontSize(20).fillColor(CD_MIDNIGHT).text(title);
  doc.moveDown(0.2);
  doc.font("Helvetica").fontSize(9.5).fillColor(CD_BLUE).text(subtitle);
  doc.moveDown(0.5);
  doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.75).strokeColor(CD_GOLD).stroke();
  doc.moveDown(0.8);
}
async function buildRiskAssessmentPdfBuffer(tf, risks) {
  const { doc, done } = createPdfShell(
    `Risk Assessment \u2014 ${tf.system_name}`,
    `EU AI Act Article 9 Risk Register (${tf.file_id})`
  );
  renderPresetHeader(
    doc,
    "CLOUD DYNASTY \xB7 EU AI ACT ARTICLE 9",
    "Standalone Risk Assessment Report",
    `${tf.system_name} v${tf.system_version} \xB7 File ID: ${tf.file_id} \xB7 Generated: ${tf.generated_at}`
  );
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  let residualSet = 0;
  for (const r of risks) {
    bySeverity[r.severity] += 1;
    if (r.residual_score !== null && r.residual_score !== void 0) residualSet += 1;
  }
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Executive Summary");
  doc.moveDown(0.25);
  doc.font("Helvetica").fontSize(9.5).fillColor("#1a1a1a").text(
    `Provider: ${tf.provider}
Intended Purpose: ${tf.intended_purpose.slice(0, 220)}
Total Identified Risks: ${risks.length} \xB7 Critical: ${bySeverity.critical} \xB7 High: ${bySeverity.high} \xB7 Medium: ${bySeverity.medium} \xB7 Low: ${bySeverity.low}
Human Residual Assessments Completed: ${residualSet} / ${risks.length}`
  );
  doc.moveDown(0.8);
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("5\xD75 Inherent Risk Matrix Distribution");
  doc.moveDown(0.3);
  const cellW = 46;
  const cellH = 22;
  const originX = 95;
  const originY = doc.y;
  const counts = /* @__PURE__ */ new Map();
  for (const r of risks) {
    const key = `${r.probability}-${r.impact}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  for (let rowIdx = 0; rowIdx < 5; rowIdx += 1) {
    const prob = 5 - rowIdx;
    const y = originY + rowIdx * cellH;
    doc.font("Helvetica-Bold").fontSize(7.5).fillColor("#555555").text(`P${prob}`, originX - 24, y + 7, { width: 20, align: "right" });
    for (let colIdx = 0; colIdx < 5; colIdx += 1) {
      const imp = colIdx + 1;
      const x = originX + colIdx * cellW;
      const score = prob * imp;
      const count = counts.get(`${prob}-${imp}`) ?? 0;
      const fill = score >= 16 ? "#f6d7d7" : score >= 10 ? "#faebc9" : score >= 5 ? "#dce8f5" : "#f2f4f7";
      doc.rect(x, y, cellW - 2, cellH - 2).fillAndStroke(fill, "#cbd5e1");
      doc.font(count > 0 ? "Helvetica-Bold" : "Helvetica").fontSize(7.5).fillColor("#111827").text(count > 0 ? `${score} (${count})` : String(score), x, y + 6, {
        width: cellW - 2,
        align: "center",
        lineBreak: false
      });
    }
  }
  doc.y = originY + 5 * cellH + 14;
  doc.font("Helvetica").fontSize(7.5).fillColor("#555555").text("Columns: Impact I1 (minor) \u2192 I5 (severe). Parentheses show number of risks in cell.");
  doc.moveDown(0.9);
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Risk Register Detail");
  doc.moveDown(0.35);
  if (risks.length === 0) {
    doc.font("Helvetica").fontSize(9).fillColor("#555555").text("No risks seeded or manually logged for this technical file.");
  } else {
    for (const r of risks) {
      doc.font("Helvetica-Bold").fontSize(10).fillColor(CD_GOLD).text(`${r.risk_id} \u2014 ${r.title}`);
      doc.font("Helvetica").fontSize(8.5).fillColor("#1a1a1a").text(
        `Category: ${r.category} \xB7 Provenance: ${r.provenance} \xB7 Status: ${r.status} \xB7 Owner: ${r.owner} \xB7 Review: ${r.review_date}`
      ).text(
        `Inherent: P${r.probability} \xD7 I${r.impact} = ${r.inherent_score} (${r.severity.toUpperCase()}) \xB7 Residual: ${r.residual_score !== null && r.residual_score !== void 0 ? `P${r.residual_probability ?? "?"} \xD7 I${r.residual_impact ?? "?"} = ${r.residual_score}` : "unset (requires human assessment)"}`
      );
      if (r.mitigation?.trim()) {
        doc.text(`Mitigation: ${r.mitigation.trim()}`);
      }
      if (r.rationale?.trim()) {
        doc.font("Helvetica-Oblique").fontSize(8).fillColor("#444444").text(`Rationale: ${r.rationale.trim()}`);
      }
      doc.moveDown(0.45);
    }
  }
  doc.moveDown(0.5);
  doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
  doc.moveDown(0.4);
  doc.font("Helvetica").fontSize(7.5).fillColor("#555555").text(
    "Note: Automated risk items are seeded strictly from observed runtime trace signals. Residual risk scoring and acceptability decisions require human governance approval and do not constitute legal certification."
  );
  stampPdfHeadersAndFooters(doc, `CLOUD DYNASTY \xB7 Risk Assessment \xB7 ${tf.system_name} (${tf.file_id})`, 0);
  doc.end();
  return done;
}
async function buildAuditTrailPdfBuffer(tf, oversightNotes) {
  const { doc, done } = createPdfShell(
    `Audit Trail \u2014 ${tf.system_name}`,
    `EU AI Act Article 12/14 Audit Trail & Hash Chain (${tf.file_id})`
  );
  const ep = tf.evidence_packet;
  renderPresetHeader(
    doc,
    "CLOUD DYNASTY \xB7 EU AI ACT ARTICLES 12 & 14",
    "Standalone Audit Trail & Integrity Report",
    `${tf.system_name} v${tf.system_version} \xB7 File ID: ${tf.file_id} \xB7 Generated: ${tf.generated_at}`
  );
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Evidence Packet Manifest");
  doc.moveDown(0.25);
  doc.font("Helvetica").fontSize(9).fillColor("#1a1a1a").text(
    `Packet ID: ${ep?.packet_id ?? "N/A"}
Period: ${ep?.period_start ?? "N/A"} \u2192 ${ep?.period_end ?? "N/A"}
Identifier Redaction: ${ep?.redacted ? "Enabled (pseudonymized)" : "Disabled"}
Evidence Items: ${ep?.items.length ?? 0} \xB7 Hash Chain Entries: ${ep?.hash_chain?.length ?? 0}
Manifest Root SHA-256: ${ep?.manifest_root_hash ?? "N/A"}`
  );
  doc.moveDown(0.8);
  const noteEntries = Object.entries(oversightNotes).filter(([, v]) => v?.trim());
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("Human Oversight & Reviewer Decision Log");
  doc.moveDown(0.25);
  if (noteEntries.length === 0) {
    doc.font("Helvetica").fontSize(8.5).fillColor("#555555").text("No human oversight decisions or reviewer notes were attached to this export.");
  } else {
    for (const [evId, note] of noteEntries) {
      doc.font("Helvetica-Bold").fontSize(8.5).fillColor(CD_GOLD).text(`${evId}: `, { continued: true }).font("Helvetica").fillColor("#1a1a1a").text(note.trim());
      doc.moveDown(0.15);
    }
  }
  doc.moveDown(0.8);
  doc.font("Helvetica-Bold").fontSize(12).fillColor(CD_MIDNIGHT).text("SHA-256 Evidence Hash Chain");
  doc.moveDown(0.25);
  const chain = ep?.hash_chain ?? [];
  if (chain.length === 0) {
    doc.font("Helvetica").fontSize(8.5).fillColor("#555555").text("No hash-chain records present in this evidence packet.");
  } else {
    for (const link of chain) {
      doc.font("Helvetica-Bold").fontSize(8.5).fillColor(CD_GOLD).text(`#${link.index} \xB7 ${link.item_id}`).font("Courier").fontSize(7).fillColor("#1f2937").text(`prev: ${link.previous_hash}`).text(`item: ${link.content_hash}`).text(`link: ${link.chain_hash}`);
      doc.moveDown(0.25);
    }
  }
  doc.moveDown(0.4);
  doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).lineWidth(0.5).strokeColor(CD_PLATINUM).stroke();
  doc.moveDown(0.4);
  doc.font("Helvetica").fontSize(7.5).fillColor("#555555").text(
    "Integrity vs. Authenticity Notice: SHA-256 hash chains verify that recorded packet contents have not changed since generation. Issuer authenticity requires verifying a detached Ed25519 signature envelope created with a persistent organizational key (or external KMS/HSM in production)."
  );
  stampPdfHeadersAndFooters(doc, `CLOUD DYNASTY \xB7 Audit Trail \xB7 ${tf.system_name} (${tf.file_id})`, 0);
  doc.end();
  return done;
}

// src/techfile/report.ts
var ReportBuilder = class {
  tf;
  risks;
  oversightNotes;
  constructor(technicalFile, options) {
    this.tf = technicalFile;
    this.risks = Array.isArray(options?.risks) ? options.risks : [];
    this.oversightNotes = options?.oversightNotes && typeof options.oversightNotes === "object" ? options.oversightNotes : {};
  }
  toEvidenceCsv() {
    return buildEvidenceCsv(this.tf);
  }
  toRisksCsv() {
    return buildRisksCsv(this.risks);
  }
  toGapsCsv() {
    return buildGapsCsv(this.tf);
  }
  toMarkdown() {
    return buildMarkdown(this.tf, this.risks, this.oversightNotes);
  }
  toJson() {
    return buildJson(this.tf, this.risks, this.oversightNotes);
  }
  async toDocxBuffer() {
    return buildDocxBuffer(this.tf, this.risks, this.oversightNotes);
  }
  async toPdfBuffer() {
    return buildPdfBuffer(this.tf, this.risks, this.oversightNotes);
  }
  async toPdfABuffer() {
    return buildPdfABuffer(this.tf, this.risks, this.oversightNotes);
  }
  async toRiskPdfBuffer() {
    return buildRiskAssessmentPdfBuffer(this.tf, this.risks);
  }
  async toAuditPdfBuffer() {
    return buildAuditTrailPdfBuffer(this.tf, this.oversightNotes);
  }
};

// src/techfile/frameworks/base.ts
function evaluateFramework(framework_id, framework_name, version, source_ref, rules, events) {
  const controls = rules.map((rule) => {
    const matched = events.filter((ev) => {
      if (rule.requireRiskFlag && ev.risk_flag) return true;
      if (rule.requireHumanAction && ev.human_action) return true;
      if (rule.requireMetrics && Object.keys(ev.metrics).length > 0) return true;
      return rule.categories.includes(ev.category);
    });
    let provenance = "missing";
    if (matched.length > 0) {
      const hasExplicit = matched.some((e) => e.category_source === "explicit");
      const hasRisk = matched.some((e) => Boolean(e.risk_flag));
      if (hasRisk) {
        provenance = "requires_verification";
      } else {
        provenance = hasExplicit ? "detected" : "inferred";
      }
    }
    return {
      framework_id,
      framework_name,
      version,
      source_ref,
      control_id: rule.control_id,
      control_title: rule.control_title,
      event_count: matched.length,
      provenance,
      rationale: rule.rationale
    };
  });
  return {
    framework_id,
    framework_name,
    version,
    source_ref,
    controls,
    disclaimer: "Mapping is a traceability aid linking operational telemetry to framework control themes. It does not constitute legal certification or formal conformity."
  };
}

// src/techfile/frameworks/iso_42001.ts
var ISO_42001_RULES = [
  {
    control_id: "A.6.2.6",
    control_title: "Operation and monitoring (logging & event records)",
    categories: ["inference" /* INFERENCE */, "decision" /* DECISION */, "audit" /* AUDIT */, "system_health" /* SYSTEM_HEALTH */],
    rationale: "Links operational runtime traces and audit snapshots to continuous AI system monitoring."
  },
  {
    control_id: "A.6.2.8",
    control_title: "AI system event logs",
    categories: ["audit" /* AUDIT */, "inference" /* INFERENCE */, "error" /* ERROR */, "security" /* SECURITY */],
    rationale: "Tracks generation of traceable runtime event records across services."
  },
  {
    control_id: "A.6.2.5",
    control_title: "Deployment and lifecycle change tracking",
    categories: ["model_update" /* MODEL_UPDATE */],
    rationale: "Records model releases, canary rollouts, and version transitions."
  },
  {
    control_id: "A.9.3",
    control_title: "Objectives and human oversight controls",
    categories: ["human_oversight" /* HUMAN_OVERSIGHT */, "override" /* OVERRIDE */],
    requireHumanAction: true,
    rationale: "Captures human reviews, overrides, approvals, and emergency stops."
  },
  {
    control_id: "A.6.2.7",
    control_title: "AI system performance evaluation",
    categories: ["performance" /* PERFORMANCE */],
    requireMetrics: true,
    rationale: "Aggregates latency, accuracy, error rate, and confidence metrics from runtime logs."
  }
];
function mapIso42001(events) {
  return evaluateFramework(
    "iso-42001",
    "ISO/IEC 42001",
    "2023 (v1.0 mapping)",
    "ISO/IEC 42001:2023 Annex A \u2014 AI Management System",
    ISO_42001_RULES,
    events
  );
}

// src/techfile/frameworks/iso_23894.ts
var ISO_23894_RULES = [
  {
    control_id: "6.3.2",
    control_title: "Risk identification from operational signals",
    categories: ["risk_signal" /* RISK_SIGNAL */, "security" /* SECURITY */, "error" /* ERROR */],
    requireRiskFlag: true,
    rationale: "Captures anomalies, adversarial probes, fairness alerts, and operational failures."
  },
  {
    control_id: "6.4",
    control_title: "Risk analysis & severity telemetry",
    categories: ["error" /* ERROR */, "risk_signal" /* RISK_SIGNAL */],
    requireMetrics: true,
    rationale: "Links quantitative telemetry (latency spikes, error rates) to risk evaluation."
  },
  {
    control_id: "6.5",
    control_title: "Risk treatment via human intervention",
    categories: ["override" /* OVERRIDE */, "human_oversight" /* HUMAN_OVERSIGHT */],
    requireHumanAction: true,
    rationale: "Evidences runtime risk mitigation through operator override or halt controls."
  },
  {
    control_id: "6.6",
    control_title: "Monitoring and review across versions",
    categories: ["model_update" /* MODEL_UPDATE */, "audit" /* AUDIT */, "performance" /* PERFORMANCE */],
    rationale: "Supports iterative risk review after model updates and performance evaluations."
  }
];
function mapIso23894(events) {
  return evaluateFramework(
    "iso-23894",
    "ISO/IEC 23894",
    "2023 (v1.0 mapping)",
    "ISO/IEC 23894:2023 \u2014 Guidance on Risk Management",
    ISO_23894_RULES,
    events
  );
}

// src/techfile/frameworks/nist_ai_rmf.ts
var NIST_AI_RMF_RULES = [
  {
    control_id: "GOVERN 1.2",
    control_title: "Accountability & audit record trails",
    categories: ["audit" /* AUDIT */, "model_update" /* MODEL_UPDATE */],
    rationale: "Demonstrates traceable operational records and change events for governance review."
  },
  {
    control_id: "MAP 2.3",
    control_title: "Documented system context & data access",
    categories: ["data_access" /* DATA_ACCESS */, "inference" /* INFERENCE */],
    rationale: "Logs feature/input access and inference context across emitting components."
  },
  {
    control_id: "MEASURE 2.5",
    control_title: "Performance, accuracy & reliability metrics",
    categories: ["performance" /* PERFORMANCE */, "system_health" /* SYSTEM_HEALTH */],
    requireMetrics: true,
    rationale: "Captures empirical runtime measurements relevant to trustworthiness evaluation."
  },
  {
    control_id: "MEASURE 2.7",
    control_title: "AI system security & resilience",
    categories: ["security" /* SECURITY */, "error" /* ERROR */],
    rationale: "Surfaces adversarial probes, auth checks, timeouts, and fallback activations."
  },
  {
    control_id: "MANAGE 2.4",
    control_title: "Operational overrides & risk response",
    categories: ["override" /* OVERRIDE */, "human_oversight" /* HUMAN_OVERSIGHT */, "risk_signal" /* RISK_SIGNAL */],
    requireRiskFlag: true,
    requireHumanAction: true,
    rationale: "Shows runtime risk flags and human intervention / emergency stop responses."
  }
];
function mapNistAiRmf(events) {
  return evaluateFramework(
    "nist-ai-rmf",
    "NIST AI RMF",
    "1.0 (v1.0 mapping)",
    "NIST AI Risk Management Framework (AI 100-1)",
    NIST_AI_RMF_RULES,
    events
  );
}

// src/techfile/frameworks/gdpr.ts
var GDPR_RULES = [
  {
    control_id: "Art. 5 / 25",
    control_title: "Data minimization & pseudonymization evidence",
    categories: ["data_access" /* DATA_ACCESS */, "audit" /* AUDIT */],
    rationale: "Tracks feature/data access events and supports pseudonymized identifier packaging."
  },
  {
    control_id: "Art. 22",
    control_title: "Automated decision-making & human intervention",
    categories: ["decision" /* DECISION */, "human_oversight" /* HUMAN_OVERSIGHT */, "override" /* OVERRIDE */],
    requireHumanAction: true,
    rationale: "Documents human review, override, approval, and rejection around automated outputs."
  },
  {
    control_id: "Art. 32",
    control_title: "Security of processing & incident signals",
    categories: ["security" /* SECURITY */, "error" /* ERROR */],
    rationale: "Captures access control checks, anomalous probes, and operational errors."
  },
  {
    control_id: "Art. 35",
    control_title: "DPIA input signals (risk & fairness anomalies)",
    categories: ["risk_signal" /* RISK_SIGNAL */],
    requireRiskFlag: true,
    rationale: "Flags elevated risk or subgroup drift signals requiring impact assessment review."
  }
];
function mapGdpr(events) {
  return evaluateFramework(
    "gdpr",
    "GDPR Documentation Links",
    "EU 2016/679 (v1.0 mapping)",
    "GDPR Articles 5, 22, 25, 32, 35",
    GDPR_RULES,
    events
  );
}

// src/techfile/frameworks/index.ts
function evaluateAllFrameworks(events) {
  return [
    mapIso42001(events),
    mapIso23894(events),
    mapNistAiRmf(events),
    mapGdpr(events)
  ];
}

// src/techfile/risk.ts
function scoreToSeverity(score) {
  if (score >= 16) return "critical";
  if (score >= 10) return "high";
  if (score >= 5) return "medium";
  return "low";
}
function buildInitialRiskRegister(events) {
  const now = (/* @__PURE__ */ new Date()).toISOString();
  const nextReview = new Date(Date.now() + 30 * 24 * 60 * 60 * 1e3).toISOString().slice(0, 10);
  const risks = [];
  const relevant = events.filter(
    (e) => Boolean(e.risk_flag) || e.category === "risk_signal" /* RISK_SIGNAL */ || e.category === "security" /* SECURITY */ || e.severity === "error" || e.severity === "critical" || e.human_action === "stop" || e.human_action === "halt"
  );
  const grouped = /* @__PURE__ */ new Map();
  for (const ev of relevant) {
    const key = ev.category === "security" /* SECURITY */ ? "security" : ev.category === "risk_signal" /* RISK_SIGNAL */ ? `risk_signal:${ev.tags.join(",") || ev.message.slice(0, 32)}` : ev.human_action === "stop" || ev.human_action === "halt" ? "emergency_stop" : ev.severity === "error" || ev.severity === "critical" ? "operational_error" : "flagged_inference";
    const list = grouped.get(key) ?? [];
    list.push(ev);
    grouped.set(key, list);
  }
  let index = 1;
  for (const [key, group] of grouped.entries()) {
    const hasCritical = group.some((e) => e.severity === "critical");
    const probability = Math.min(5, Math.max(1, group.length >= 4 ? 4 : group.length >= 2 ? 3 : 2));
    const impact = key === "emergency_stop" || hasCritical ? 5 : key === "security" || key.startsWith("risk_signal") ? 4 : 3;
    const score = probability * impact;
    const title = key === "security" ? "Security / adversarial input events" : key === "emergency_stop" ? "Supervisor emergency stop / halt triggered" : key === "operational_error" ? "Model call timeout / runtime error" : key.startsWith("risk_signal") ? group[0].message.slice(0, 90) : "High-stakes inference flagged for review";
    risks.push({
      risk_id: `RSK-${String(index).padStart(3, "0")}`,
      title,
      category: group[0].category,
      source_event_ids: group.map((e) => e.event_id),
      provenance: "requires_verification",
      probability,
      impact,
      inherent_score: score,
      severity: scoreToSeverity(score),
      mitigation: "",
      residual_probability: null,
      residual_impact: null,
      residual_score: null,
      owner: "Unassigned",
      review_date: nextReview,
      status: "open",
      rationale: `Derived from ${group.length} observed runtime event(s). Requires human risk-owner confirmation and documented mitigation before closure.`,
      history: [{ timestamp: now, note: `Auto-seeded from ${group.length} trace event(s).` }]
    });
    index += 1;
  }
  return risks.sort((a, b) => b.inherent_score - a.inherent_score);
}

// src/techfile/analytics.ts
var DEFAULT_THRESHOLDS = {
  maxErrorRate: 5,
  maxLatencyMs: 2e3,
  minConfidence: 0.75,
  maxRiskFlags: 2
};
function percentile95(values) {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  return sorted[idx];
}
function buildAnalytics(events, customThresholds) {
  const thresholds = {
    maxErrorRate: customThresholds?.maxErrorRate ?? DEFAULT_THRESHOLDS.maxErrorRate,
    maxLatencyMs: customThresholds?.maxLatencyMs ?? DEFAULT_THRESHOLDS.maxLatencyMs,
    minConfidence: customThresholds?.minConfidence ?? DEFAULT_THRESHOLDS.minConfidence,
    maxRiskFlags: customThresholds?.maxRiskFlags ?? DEFAULT_THRESHOLDS.maxRiskFlags
  };
  const total = events.length;
  const errorCount = events.filter(
    (e) => e.severity === "error" || e.severity === "critical" || e.category === "error"
  ).length;
  const errorRate = total > 0 ? Number((errorCount / total * 100).toFixed(2)) : null;
  const oversightCount = events.filter(
    (e) => Boolean(e.human_action) || e.category === "human_oversight"
  ).length;
  const overrideCount = events.filter(
    (e) => e.human_action === "override" || e.category === "override"
  ).length;
  const stopCount = events.filter(
    (e) => e.human_action === "stop" || e.human_action === "halt"
  ).length;
  const riskFlagCount = events.filter((e) => Boolean(e.risk_flag)).length;
  const securityEventCount = events.filter((e) => e.category === "security").length;
  const severityDistribution = {};
  const metricValues = /* @__PURE__ */ new Map();
  const timelineBuckets = /* @__PURE__ */ new Map();
  const byVersion = /* @__PURE__ */ new Map();
  for (const ev of events) {
    severityDistribution[ev.severity] = (severityDistribution[ev.severity] ?? 0) + 1;
    for (const [k, v] of Object.entries(ev.metrics)) {
      const list = metricValues.get(k) ?? [];
      list.push(v);
      metricValues.set(k, list);
    }
    const bucket = ev.timestamp_status === "valid" && ev.timestamp ? ev.timestamp.slice(0, 13) + ":00Z" : "un-timestamped";
    const tEntry = timelineBuckets.get(bucket) ?? { count: 0, errors: 0, risks: 0 };
    tEntry.count += 1;
    if (ev.severity === "error" || ev.severity === "critical" || ev.category === "error") {
      tEntry.errors += 1;
    }
    if (ev.risk_flag) tEntry.risks += 1;
    timelineBuckets.set(bucket, tEntry);
    const ver = ev.model_version ?? "unspecified";
    const vList = byVersion.get(ver) ?? [];
    vList.push(ev);
    byVersion.set(ver, vList);
  }
  const metricsStats = {};
  for (const [k, vals] of metricValues.entries()) {
    const sum = vals.reduce((a, b) => a + b, 0);
    metricsStats[k] = {
      count: vals.length,
      mean: Number((sum / vals.length).toFixed(4)),
      min: Number(Math.min(...vals).toFixed(4)),
      max: Number(Math.max(...vals).toFixed(4)),
      p95: Number(percentile95(vals).toFixed(4))
    };
  }
  const timeline = Array.from(timelineBuckets.entries()).sort((a, b) => a[0].localeCompare(b[0])).map(([bucket, data]) => ({ bucket, ...data }));
  const modelVersions = Array.from(byVersion.entries()).sort((a, b) => a[0].localeCompare(b[0])).map(([version, list]) => {
    const avg = (key) => {
      const vals = list.map((e) => e.metrics[key]).filter((n) => typeof n === "number");
      if (vals.length === 0) return null;
      return Number((vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(4));
    };
    return {
      version,
      event_count: list.length,
      error_count: list.filter(
        (e) => e.severity === "error" || e.severity === "critical" || e.category === "error"
      ).length,
      risk_flags: list.filter((e) => Boolean(e.risk_flag)).length,
      oversight_actions: list.filter((e) => Boolean(e.human_action)).length,
      avg_latency_ms: avg("latency_ms"),
      avg_confidence: avg("confidence"),
      avg_accuracy: avg("accuracy")
    };
  });
  const alerts = [];
  if (errorRate !== null && errorRate > thresholds.maxErrorRate) {
    alerts.push({
      alert_id: "ALT-ERR-RATE",
      severity: errorRate > thresholds.maxErrorRate * 2 ? "critical" : "warning",
      metric: "error_rate_pct",
      message: `Observed error rate (${errorRate}%) exceeded threshold (${thresholds.maxErrorRate}%).`,
      observed: errorRate,
      threshold: thresholds.maxErrorRate
    });
  }
  if (metricsStats.latency_ms && metricsStats.latency_ms.p95 > thresholds.maxLatencyMs) {
    alerts.push({
      alert_id: "ALT-LAT-P95",
      severity: metricsStats.latency_ms.p95 > thresholds.maxLatencyMs * 2 ? "critical" : "warning",
      metric: "latency_ms_p95",
      message: `Observed p95 latency (${metricsStats.latency_ms.p95} ms) exceeded threshold (${thresholds.maxLatencyMs} ms).`,
      observed: metricsStats.latency_ms.p95,
      threshold: thresholds.maxLatencyMs
    });
  }
  if (metricsStats.confidence && metricsStats.confidence.mean < thresholds.minConfidence) {
    alerts.push({
      alert_id: "ALT-CONF-MEAN",
      severity: "warning",
      metric: "confidence_mean",
      message: `Mean model confidence (${metricsStats.confidence.mean}) is below threshold (${thresholds.minConfidence}).`,
      observed: metricsStats.confidence.mean,
      threshold: thresholds.minConfidence
    });
  }
  if (riskFlagCount > thresholds.maxRiskFlags) {
    alerts.push({
      alert_id: "ALT-RISK-FLAGS",
      severity: riskFlagCount > thresholds.maxRiskFlags * 2 ? "critical" : "warning",
      metric: "risk_flags",
      message: `Observed risk flags (${riskFlagCount}) exceeded threshold (${thresholds.maxRiskFlags}).`,
      observed: riskFlagCount,
      threshold: thresholds.maxRiskFlags
    });
  }
  return {
    total_events: total,
    error_count: errorCount,
    error_rate: errorRate,
    oversight_count: oversightCount,
    override_count: overrideCount,
    stop_count: stopCount,
    risk_flag_count: riskFlagCount,
    security_event_count: securityEventCount,
    metrics_stats: metricsStats,
    timeline,
    severity_distribution: severityDistribution,
    model_versions: modelVersions,
    alerts,
    thresholds
  };
}

// src/techfile/validation.ts
var MAX_TRACE_TEXT_BYTES = 8 * 1024 * 1024;
var MAX_ZIP_BASE64_BYTES = 10 * 1024 * 1024;
var MAX_ZIP_ENTRIES = 50;
var MAX_ZIP_UNCOMPRESSED_BYTES = 12 * 1024 * 1024;
var MAX_RISKS_COUNT = 500;
var MAX_OVERSIGHT_NOTES = 500;
var MAX_EVIDENCE_ITEMS = 1e3;
var MAX_EVIDENCE_PACKET_BYTES = 8 * 1024 * 1024;
function sanitizeDownloadFilename(rawId, fallback = "technical_file") {
  const cleaned = String(rawId ?? "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 64);
  return cleaned || fallback;
}
function sanitizeString(value, fallback, maxLen = 500) {
  if (typeof value !== "string") return fallback;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}
function clampFinite(value, min, max) {
  if (typeof value !== "number" || !Number.isFinite(value)) return void 0;
  return Math.min(max, Math.max(min, value));
}
function severityFromScore(score) {
  if (score >= 16) return "critical";
  if (score >= 10) return "high";
  if (score >= 5) return "medium";
  return "low";
}
function validateGenerateBody(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "Request body must be a JSON object." };
  }
  const b = body;
  const tracesText = typeof b.tracesText === "string" ? b.tracesText : "";
  if (Buffer.byteLength(tracesText, "utf-8") > MAX_TRACE_TEXT_BYTES) {
    return { ok: false, error: "Trace payload exceeds 8 MB maximum size." };
  }
  let thresholds;
  if (b.thresholds && typeof b.thresholds === "object" && !Array.isArray(b.thresholds)) {
    const t = b.thresholds;
    thresholds = {
      maxErrorRate: clampFinite(t.maxErrorRate, 0, 100),
      maxLatencyMs: clampFinite(t.maxLatencyMs, 1, 6e5),
      minConfidence: clampFinite(t.minConfidence, 0, 1),
      maxRiskFlags: clampFinite(t.maxRiskFlags, 0, 1e4)
    };
  }
  return {
    ok: true,
    data: {
      tracesText,
      systemName: sanitizeString(b.systemName, "Demo High-Risk AI System", 160),
      systemVersion: sanitizeString(b.systemVersion, "1.0.0", 48),
      provider: sanitizeString(b.provider, "Cloud Dynasty Labs", 160),
      intendedPurpose: sanitizeString(
        b.intendedPurpose,
        "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
        1e3
      ),
      redactIdentifiers: b.redactIdentifiers === void 0 ? true : Boolean(b.redactIdentifiers),
      formatHint: typeof b.formatHint === "string" ? b.formatHint.toLowerCase().slice(0, 16) : void 0,
      sourceName: sanitizeString(b.sourceName, "web-input", 80),
      thresholds
    }
  };
}
function validateTechnicalFilePayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const obj = payload;
  return typeof obj.file_id === "string" && typeof obj.system_name === "string" && Array.isArray(obj.sections);
}
var VALID_RISK_STATUSES = /* @__PURE__ */ new Set([
  "open",
  "mitigating",
  "accepted",
  "closed"
]);
var VALID_RISK_PROVENANCE = /* @__PURE__ */ new Set([
  "detected",
  "inferred",
  "manual",
  "missing",
  "requires_verification"
]);
function validateRisksPayload(raw) {
  if (raw === void 0 || raw === null) {
    return { ok: true, risks: [] };
  }
  if (!Array.isArray(raw)) {
    return { ok: false, error: "risks payload must be an array." };
  }
  if (raw.length > MAX_RISKS_COUNT) {
    return { ok: false, error: `risks payload exceeds maximum of ${MAX_RISKS_COUNT} items.` };
  }
  const risks = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      return { ok: false, error: `Invalid risk entry at index ${i}.` };
    }
    const r = item;
    const probability = Math.round(clampFinite(r.probability, 1, 5) ?? 3);
    const impact = Math.round(clampFinite(r.impact, 1, 5) ?? 3);
    const inherentScore = probability * impact;
    const rawResProb = clampFinite(r.residual_probability, 1, 5);
    const rawResImp = clampFinite(r.residual_impact, 1, 5);
    const residualProbability = rawResProb !== void 0 ? Math.round(rawResProb) : null;
    const residualImpact = rawResImp !== void 0 ? Math.round(rawResImp) : null;
    const residualScore = residualProbability !== null && residualImpact !== null ? residualProbability * residualImpact : null;
    const status = typeof r.status === "string" && VALID_RISK_STATUSES.has(r.status) ? r.status : "open";
    const provenance = typeof r.provenance === "string" && VALID_RISK_PROVENANCE.has(r.provenance) ? r.provenance : "requires_verification";
    const sourceEventIds = Array.isArray(r.source_event_ids) ? r.source_event_ids.filter((id) => typeof id === "string").slice(0, 100).map((id) => id.slice(0, 128)) : [];
    const history = Array.isArray(r.history) ? r.history.filter((h) => Boolean(h) && typeof h === "object").slice(-50).map((h) => ({
      timestamp: sanitizeString(h.timestamp, "", 64),
      note: sanitizeString(h.note, "", 400)
    })) : [];
    risks.push({
      risk_id: sanitizeString(r.risk_id, `RSK-${String(i + 1).padStart(3, "0")}`, 64),
      title: sanitizeString(r.title, "Untitled risk", 240),
      category: sanitizeString(r.category, "manual_review", 80),
      source_event_ids: sourceEventIds,
      provenance,
      probability,
      impact,
      inherent_score: inherentScore,
      severity: severityFromScore(inherentScore),
      mitigation: typeof r.mitigation === "string" ? r.mitigation.slice(0, 2e3) : "",
      residual_probability: residualProbability,
      residual_impact: residualImpact,
      residual_score: residualScore,
      owner: sanitizeString(r.owner, "Unassigned", 120),
      review_date: sanitizeString(r.review_date, "", 32),
      status,
      rationale: typeof r.rationale === "string" ? r.rationale.slice(0, 1e3) : "",
      history
    });
  }
  return { ok: true, risks };
}
function validateOversightNotesPayload(raw) {
  if (raw === void 0 || raw === null) {
    return { ok: true, notes: {} };
  }
  if (typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "oversightNotes payload must be an object." };
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_OVERSIGHT_NOTES) {
    return {
      ok: false,
      error: `oversightNotes exceeds maximum of ${MAX_OVERSIGHT_NOTES} entries.`
    };
  }
  const notes = {};
  for (const [key, value] of entries) {
    if (typeof value !== "string") continue;
    const cleanKey = key.trim().slice(0, 128);
    if (!cleanKey) continue;
    const cleanVal = value.trim().slice(0, 2e3);
    if (cleanVal) {
      notes[cleanKey] = cleanVal;
    }
  }
  return { ok: true, notes };
}
function validateEvidencePacketPayload(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "evidencePacket must be a JSON object.", status: 400 };
  }
  const obj = raw;
  if (typeof obj.packet_id !== "string" || !obj.packet_id.trim() || obj.packet_id.length > 128) {
    return { ok: false, error: "evidencePacket must include a valid packet_id string.", status: 400 };
  }
  if (!Array.isArray(obj.items)) {
    return { ok: false, error: "evidencePacket.items must be an array.", status: 400 };
  }
  if (obj.items.length > MAX_EVIDENCE_ITEMS) {
    return {
      ok: false,
      error: `evidencePacket.items exceeds maximum of ${MAX_EVIDENCE_ITEMS} items.`,
      status: 413
    };
  }
  for (let i = 0; i < obj.items.length; i += 1) {
    const item = obj.items[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      return { ok: false, error: `Invalid evidence item at index ${i}.`, status: 400 };
    }
    const it = item;
    if (typeof it.item_id !== "string" || typeof it.category !== "string" || !Array.isArray(it.articles) || !Array.isArray(it.annex_sections) || !Array.isArray(it.source_events) || !it.details || typeof it.details !== "object" || Array.isArray(it.details)) {
      return {
        ok: false,
        error: `Evidence item at index ${i} is missing required fields.`,
        status: 400
      };
    }
  }
  if (obj.hash_chain !== void 0 && !Array.isArray(obj.hash_chain)) {
    return { ok: false, error: "evidencePacket.hash_chain must be an array when provided.", status: 400 };
  }
  if (Array.isArray(obj.hash_chain) && obj.hash_chain.length > MAX_EVIDENCE_ITEMS) {
    return {
      ok: false,
      error: `evidencePacket.hash_chain exceeds maximum of ${MAX_EVIDENCE_ITEMS} entries.`,
      status: 413
    };
  }
  try {
    const byteLen = Buffer.byteLength(JSON.stringify(raw), "utf-8");
    if (byteLen > MAX_EVIDENCE_PACKET_BYTES) {
      return {
        ok: false,
        error: `evidencePacket exceeds maximum size of ${MAX_EVIDENCE_PACKET_BYTES} bytes.`,
        status: 413
      };
    }
  } catch {
    return { ok: false, error: "evidencePacket could not be serialized.", status: 400 };
  }
  return { ok: true, packet: raw };
}

// src/techfile/jobQueue.ts
import crypto5 from "node:crypto";
var MAX_JOBS = 100;
var JOB_TTL_MS = 15 * 60 * 1e3;
var MAX_CONCURRENCY = 2;
var ExportJobQueue = class {
  jobs = /* @__PURE__ */ new Map();
  queue = [];
  activeCount = 0;
  enqueue(format, run) {
    this.pruneExpired();
    if (this.jobs.size >= MAX_JOBS) {
      const oldestKey = this.jobs.keys().next().value;
      if (oldestKey) this.jobs.delete(oldestKey);
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    const jobId = `JOB-${crypto5.randomBytes(6).toString("hex").toUpperCase()}`;
    const job = {
      job_id: jobId,
      format,
      status: "queued",
      created_at: nowIso,
      updated_at: nowIso,
      expiresAtMs: Date.now() + JOB_TTL_MS,
      run
    };
    this.jobs.set(jobId, job);
    this.queue.push(jobId);
    this.drain();
    return this.toPublicInfo(job);
  }
  getInfo(jobId) {
    this.pruneExpired();
    const job = this.jobs.get(jobId);
    return job ? this.toPublicInfo(job) : null;
  }
  getArtifact(jobId) {
    this.pruneExpired();
    const job = this.jobs.get(jobId);
    if (!job) return null;
    return {
      status: job.status,
      buffer: job.result,
      filename: job.filename,
      contentType: job.content_type,
      error: job.error
    };
  }
  getStats() {
    this.pruneExpired();
    let queued = 0;
    let running = 0;
    for (const j of this.jobs.values()) {
      if (j.status === "queued") queued += 1;
      if (j.status === "running") running += 1;
    }
    return {
      queued,
      running,
      total_cached: this.jobs.size,
      max_concurrency: MAX_CONCURRENCY
    };
  }
  toPublicInfo(job) {
    return {
      job_id: job.job_id,
      format: job.format,
      status: job.status,
      ...job.filename ? { filename: job.filename } : {},
      ...job.content_type ? { content_type: job.content_type } : {},
      ...job.size_bytes !== void 0 ? { size_bytes: job.size_bytes } : {},
      ...job.error ? { error: job.error } : {},
      created_at: job.created_at,
      updated_at: job.updated_at
    };
  }
  pruneExpired() {
    const now = Date.now();
    for (const [id, job] of this.jobs.entries()) {
      if (job.expiresAtMs <= now && job.status !== "running") {
        this.jobs.delete(id);
      }
    }
  }
  drain() {
    while (this.activeCount < MAX_CONCURRENCY && this.queue.length > 0) {
      const nextId = this.queue.shift();
      if (!nextId) break;
      const job = this.jobs.get(nextId);
      if (!job || job.status !== "queued") continue;
      this.activeCount += 1;
      job.status = "running";
      job.updated_at = (/* @__PURE__ */ new Date()).toISOString();
      void job.run().then(({ buffer, filename, contentType }) => {
        job.result = buffer;
        job.filename = filename;
        job.content_type = contentType;
        job.size_bytes = buffer.length;
        job.status = "completed";
        job.updated_at = (/* @__PURE__ */ new Date()).toISOString();
        job.expiresAtMs = Date.now() + JOB_TTL_MS;
      }).catch((err) => {
        job.status = "failed";
        job.error = err instanceof Error ? err.message : "Background export failed.";
        job.updated_at = (/* @__PURE__ */ new Date()).toISOString();
        job.expiresAtMs = Date.now() + JOB_TTL_MS;
      }).finally(() => {
        this.activeCount -= 1;
        this.drain();
      });
    }
  }
};

// src/routes/context.ts
function createRouteContext(params) {
  const generatedFiles = /* @__PURE__ */ new Map();
  const exportJobQueue = new ExportJobQueue();
  function buildBundle(events, ingestionReport, meta) {
    const mapper = new AIActMapper();
    const mappings = mapper.mapBatch(events);
    const articleCoverage = mapper.buildArticleCoverage(mappings);
    const policyRules = mapper.getPolicyRules();
    const frameworks = evaluateAllFrameworks(events);
    const risks = buildInitialRiskRegister(events);
    const analytics = buildAnalytics(events, meta.thresholds);
    const generator = new TechnicalFileGenerator(
      meta.systemName,
      meta.systemVersion,
      meta.provider,
      meta.intendedPurpose
    );
    const technicalFile = generator.generate(events, null, null, {
      redacted: meta.redactIdentifiers
    });
    generatedFiles.set(technicalFile.file_id, technicalFile);
    if (generatedFiles.size > 50) {
      const oldestKey = generatedFiles.keys().next().value;
      if (oldestKey) generatedFiles.delete(oldestKey);
    }
    const rb = new ReportBuilder(technicalFile);
    return {
      technicalFile,
      events,
      mappings,
      articleCoverage,
      policyRules,
      ingestionReport,
      frameworks,
      risks,
      analytics,
      markdown: rb.toMarkdown()
    };
  }
  async function renderExportArtifact(format, tf, risks, oversightNotes) {
    const rb = new ReportBuilder(tf, { risks, oversightNotes });
    const baseName = sanitizeDownloadFilename(tf.file_id);
    switch (format) {
      case "md":
        return {
          buffer: Buffer.from(rb.toMarkdown(), "utf-8"),
          filename: `${baseName}_technical_file.md`,
          contentType: "text/markdown; charset=utf-8"
        };
      case "json":
        return {
          buffer: Buffer.from(rb.toJson(), "utf-8"),
          filename: `${baseName}_technical_file.json`,
          contentType: "application/json; charset=utf-8"
        };
      case "csv":
        return {
          buffer: Buffer.from(rb.toEvidenceCsv(), "utf-8"),
          filename: `${baseName}_evidence.csv`,
          contentType: "text/csv; charset=utf-8"
        };
      case "risks-csv":
        return {
          buffer: Buffer.from(rb.toRisksCsv(), "utf-8"),
          filename: `${baseName}_risk_register.csv`,
          contentType: "text/csv; charset=utf-8"
        };
      case "gaps-csv":
        return {
          buffer: Buffer.from(rb.toGapsCsv(), "utf-8"),
          filename: `${baseName}_compliance_gaps.csv`,
          contentType: "text/csv; charset=utf-8"
        };
      case "docx":
        return {
          buffer: await rb.toDocxBuffer(),
          filename: `${baseName}_technical_file.docx`,
          contentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        };
      case "pdf":
        return {
          buffer: await rb.toPdfBuffer(),
          filename: `${baseName}_technical_file.pdf`,
          contentType: "application/pdf"
        };
      case "pdfa":
        return {
          buffer: await rb.toPdfABuffer(),
          filename: `${baseName}_technical_file_pdfa2b.pdf`,
          contentType: "application/pdf"
        };
      case "risk-pdf":
        return {
          buffer: await rb.toRiskPdfBuffer(),
          filename: `${baseName}_risk_assessment.pdf`,
          contentType: "application/pdf"
        };
      case "audit-pdf":
        return {
          buffer: await rb.toAuditPdfBuffer(),
          filename: `${baseName}_audit_trail.pdf`,
          contentType: "application/pdf"
        };
      default:
        return null;
    }
  }
  return {
    appVersion: params.appVersion,
    generatedFiles,
    exportJobQueue,
    rateLimitStore: params.rateLimitStore,
    rateLimitConfiguredMode: params.rateLimitConfiguredMode,
    rateLimitWarning: params.rateLimitWarning,
    buildBundle,
    renderExportArtifact
  };
}

// src/routes/index.ts
import express from "express";

// src/techfile/openapi.ts
function buildOpenApiSpec() {
  return {
    openapi: "3.1.0",
    info: {
      title: "Cloud Dynasty TECHFILE BUILDER API",
      version: "2.1.0",
      description: "Convert runtime AI telemetry traces into EU AI Act (Articles 9\u201315 & Annex IV) evidence packets, SHA-256 hash chains, optional detached Ed25519 signatures, risk registers, and multi-format audit reports. Outputs are compliance-support artifacts, not legal certification.",
      contact: {
        name: "Cloud Dynasty"
      }
    },
    servers: [
      { url: "/api/v1", description: "Versioned v1 API" },
      { url: "/api", description: "Backward-compatible alias" }
    ],
    tags: [
      { name: "System", description: "Health, sample traces, frameworks, and API docs" },
      { name: "Ingestion", description: "Buffered, streamed, and ZIP trace ingestion" },
      { name: "Cryptography", description: "SHA-256 hash-chain verification and Ed25519 signing" },
      { name: "Exports", description: "Audit report generation in PDF, DOCX, MD, JSON, and CSV" },
      { name: "Governance", description: "Custom regulatory rule packs, version diffing, and drift comparison" },
      { name: "Enterprise", description: "KMS status, OTel/SIEM webhooks, and async export job queue" }
    ],
    components: {
      schemas: {
        ErrorResponse: {
          type: "object",
          required: ["error"],
          properties: {
            error: { type: "string" }
          }
        },
        SigningKeyInfo: {
          type: "object",
          required: ["algorithm", "key_id", "key_source"],
          properties: {
            algorithm: { type: "string", enum: ["ed25519"] },
            key_id: { type: "string" },
            key_source: { type: "string", enum: ["env_configured", "ephemeral_session"] },
            public_key_pem: { type: "string" },
            fingerprint_sha256: { type: "string" }
          }
        },
        DetachedSignatureEnvelope: {
          type: "object",
          required: [
            "algorithm",
            "key_id",
            "key_source",
            "signed_at",
            "packet_id",
            "manifest_root_hash",
            "payload_digest_sha256",
            "signature_base64",
            "public_key_pem",
            "authenticity_notice"
          ],
          properties: {
            algorithm: {
              type: "string",
              enum: [
                "ed25519",
                "ecdsa-p256-sha256",
                "ecdsa-p384-sha384",
                "rsa-pss-sha256",
                "rsa-pkcs1-sha256"
              ]
            },
            key_id: { type: "string" },
            key_source: {
              type: "string",
              enum: ["external_kms", "env_configured", "ephemeral_session"]
            },
            kms_provider: { type: "string" },
            kms_algorithm: { type: "string" },
            signed_at: { type: "string", format: "date-time" },
            packet_id: { type: "string" },
            manifest_root_hash: { type: "string" },
            payload_digest_sha256: { type: "string" },
            signature_base64: { type: "string" },
            public_key_pem: { type: "string" },
            authenticity_notice: { type: "string" }
          }
        },
        ThresholdsInput: {
          type: "object",
          properties: {
            maxErrorRate: { type: "number", minimum: 0, maximum: 100 },
            maxLatencyMs: { type: "number", minimum: 1, maximum: 6e5 },
            minConfidence: { type: "number", minimum: 0, maximum: 1 },
            maxRiskFlags: { type: "number", minimum: 0, maximum: 1e4 }
          }
        }
      },
      responses: {
        RateLimited: {
          description: "Too many requests from this client IP",
          content: {
            "application/json": { schema: { $ref: "#/components/schemas/ErrorResponse" } }
          }
        }
      }
    },
    paths: {
      "/health": {
        get: {
          tags: ["System"],
          summary: "Health check and active signing key info",
          responses: {
            "200": { description: "Service healthy with active Ed25519 key metadata" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/sample": {
        get: {
          tags: ["System"],
          summary: "Load bundled sample JSONL traces and default system metadata",
          responses: {
            "200": { description: "Sample trace bundle" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/frameworks": {
        get: {
          tags: ["System"],
          summary: "List supported regulatory traceability frameworks",
          responses: {
            "200": { description: "Framework metadata list (ISO 42001, ISO 23894, NIST AI RMF, GDPR)" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/generate": {
        post: {
          tags: ["Ingestion"],
          summary: "Ingest JSON/JSONL/CSV/YAML/XML trace text and generate technical file bundle",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    tracesText: { type: "string", description: "Raw trace text (max 8 MB)" },
                    systemName: { type: "string" },
                    systemVersion: { type: "string" },
                    provider: { type: "string" },
                    intendedPurpose: { type: "string" },
                    redactIdentifiers: { type: "boolean", default: true },
                    formatHint: { type: "string", enum: ["jsonl", "json", "csv", "yaml", "xml"] },
                    thresholds: { $ref: "#/components/schemas/ThresholdsInput" }
                  }
                }
              }
            }
          },
          responses: {
            "200": { description: "Generated technical file, mappings, risks, analytics, and markdown" },
            "400": { description: "Invalid input payload" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/ingest-stream": {
        post: {
          tags: ["Ingestion"],
          summary: "Stream large NDJSON/JSONL or CSV trace logs line-by-line (max 50 MB / 50k records)",
          parameters: [
            {
              name: "format",
              in: "query",
              schema: { type: "string", enum: ["jsonl", "csv"], default: "jsonl" }
            },
            {
              name: "redact",
              in: "query",
              schema: { type: "boolean", default: true }
            },
            { name: "sourceName", in: "query", schema: { type: "string" } },
            { name: "systemName", in: "query", schema: { type: "string" } },
            { name: "systemVersion", in: "query", schema: { type: "string" } },
            { name: "provider", in: "query", schema: { type: "string" } },
            { name: "intendedPurpose", in: "query", schema: { type: "string" } }
          ],
          requestBody: {
            required: true,
            content: {
              "application/x-ndjson": { schema: { type: "string" } },
              "text/csv": { schema: { type: "string" } },
              "text/plain": { schema: { type: "string" } }
            }
          },
          responses: {
            "200": { description: "Stream-ingested technical file bundle and stream_meta" },
            "400": { description: "Stream parse or limit error" },
            "413": { description: "Stream exceeded maximum byte cap" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/ingest-zip": {
        post: {
          tags: ["Ingestion"],
          summary: "Safely extract and ingest bounded base64 ZIP archives",
          responses: {
            "200": { description: "Generated technical file bundle" },
            "400": { description: "Invalid or unsafe ZIP archive" },
            "413": { description: "Archive exceeded upload size limit" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/verify": {
        post: {
          tags: ["Cryptography"],
          summary: "Verify SHA-256 item digests, hash chain links, and manifest root hash",
          responses: {
            "200": { description: "Integrity verification report" },
            "400": { description: "Invalid evidence packet" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/signing/public-key": {
        get: {
          tags: ["Cryptography"],
          summary: "Export the active Ed25519 public key PEM and SHA-256 fingerprint",
          responses: {
            "200": {
              description: "Active public key metadata",
              content: {
                "application/json": { schema: { $ref: "#/components/schemas/SigningKeyInfo" } }
              }
            },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/sign": {
        post: {
          tags: ["Cryptography"],
          summary: "Generate detached Ed25519 signature envelope for an evidence packet manifest",
          responses: {
            "200": {
              description: "Detached Ed25519 signature envelope",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/DetachedSignatureEnvelope" }
                }
              }
            },
            "400": { description: "Missing or invalid evidence packet" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/verify-signature": {
        post: {
          tags: ["Cryptography"],
          summary: "Verify a detached Ed25519, ECDSA, or RSA signature envelope against an evidence packet",
          responses: {
            "200": { description: "Signature verification result" },
            "400": { description: "Missing packet or signature envelope" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/export/{format}": {
        post: {
          tags: ["Exports"],
          summary: "Export technical file in PDF, DOCX, Markdown, JSON, or formula-safe CSV",
          parameters: [
            {
              name: "format",
              in: "path",
              required: true,
              schema: {
                type: "string",
                enum: ["pdf", "pdfa", "risk-pdf", "audit-pdf", "docx", "md", "json", "csv", "risks-csv", "gaps-csv"]
              }
            }
          ],
          responses: {
            "200": { description: "Exported document or CSV attachment" },
            "400": { description: "Invalid format or payload" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/rule-packs/validate": {
        post: {
          tags: ["Governance"],
          summary: "Validate a custom regulatory rule pack JSON schema (ReDoS-safe keyword/category matchers)",
          responses: {
            "200": { description: "Validated rule pack metadata" },
            "400": { description: "Schema validation error" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/rule-packs/diff": {
        post: {
          tags: ["Governance"],
          summary: "Diff two custom regulatory rule pack versions (added, removed, modified rules)",
          responses: {
            "200": { description: "Rule pack diff report" },
            "400": { description: "Invalid base or next rule pack" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/drift/compare": {
        post: {
          tags: ["Governance"],
          summary: "Compare two technical file snapshots for historical drift across errors, risks, gaps, and models",
          responses: {
            "200": { description: "Cross-batch drift comparison report" },
            "400": { description: "Invalid baseline or candidate payload" },
            "429": { $ref: "#/components/responses/RateLimited" }
          }
        }
      },
      "/enterprise/status": {
        get: {
          tags: ["Enterprise"],
          summary: "Inspect active signing provider, rate-limiter mode, webhook readiness, and job queue stats (zero secrets)",
          responses: { "200": { description: "Enterprise infrastructure adapter status" } }
        }
      },
      "/ingest-otel": {
        post: {
          tags: ["Enterprise"],
          summary: "Authenticated OpenTelemetry OTLP/JSON log & span webhook ingestion (requires TECHFILE_WEBHOOK_SECRET)",
          responses: {
            "200": { description: "Normalized trace bundle" },
            "401": { description: "Invalid Bearer token or HMAC-SHA256 signature" },
            "503": { description: "TECHFILE_WEBHOOK_SECRET not configured" }
          }
        }
      },
      "/ingest-siem": {
        post: {
          tags: ["Enterprise"],
          summary: "Authenticated SIEM JSON webhook ingestion (requires TECHFILE_WEBHOOK_SECRET)",
          responses: {
            "200": { description: "Normalized trace bundle" },
            "401": { description: "Invalid Bearer token or HMAC-SHA256 signature" },
            "503": { description: "TECHFILE_WEBHOOK_SECRET not configured" }
          }
        }
      },
      "/jobs/export/{format}": {
        post: {
          tags: ["Enterprise"],
          summary: "Enqueue a non-blocking background report export job (returns 202 Accepted)",
          responses: {
            "202": { description: "Job accepted with status_url and download_url" },
            "400": { description: "Invalid format or payload" }
          }
        }
      },
      "/jobs/{jobId}": {
        get: {
          tags: ["Enterprise"],
          summary: "Check status of an async background export job",
          responses: {
            "200": { description: "Job status metadata" },
            "404": { description: "Job not found or expired" }
          }
        }
      },
      "/jobs/{jobId}/download": {
        get: {
          tags: ["Enterprise"],
          summary: "Download completed artifact from an async background export job",
          responses: {
            "200": { description: "Generated report binary/text attachment" },
            "409": { description: "Job not completed yet" },
            "404": { description: "Job not found or expired" }
          }
        }
      },
      "/openapi.json": {
        get: {
          tags: ["System"],
          summary: "Retrieve this OpenAPI 3.1.0 JSON specification",
          responses: { "200": { description: "OpenAPI 3.1 JSON document" } }
        }
      },
      "/docs": {
        get: {
          tags: ["System"],
          summary: "View self-hosted zero-CDN HTML API reference documentation",
          responses: { "200": { description: "HTML API documentation page" } }
        }
      }
    }
  };
}
function escapeHtml(text) {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function buildApiDocsHtml() {
  const spec = buildOpenApiSpec();
  const rows = [];
  for (const [routePath, methods] of Object.entries(spec.paths)) {
    for (const [method, rawOp] of Object.entries(methods)) {
      const tag = escapeHtml(rawOp.tags?.[0] ?? "API");
      const summary = escapeHtml(rawOp.summary ?? "");
      const statusList = Object.keys(rawOp.responses ?? {}).map((code) => `<code>${escapeHtml(code)}</code>`).join(" ");
      rows.push(
        `<tr>
          <td><span class="method m-${escapeHtml(method.toLowerCase())}">${escapeHtml(method.toUpperCase())}</span></td>
          <td class="path"><code>/api/v1${escapeHtml(routePath)}</code></td>
          <td>${tag}</td>
          <td>${summary}</td>
          <td class="codes">${statusList}</td>
        </tr>`
      );
    }
  }
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(spec.info.title)} \u2014 Reference</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #070a10; color: #f2f1ed; margin: 0; padding: 32px 24px; line-height: 1.5; }
    main { max-width: 1080px; margin: 0 auto; }
    h1 { font-size: 26px; margin: 0 0 6px; letter-spacing: -0.02em; }
    .meta { color: #c9a96e; font-size: 13px; margin-bottom: 12px; }
    .desc { color: #b7beca; max-width: 78ch; font-size: 14px; margin-bottom: 24px; }
    .links { margin-bottom: 24px; font-size: 13px; }
    .links a { color: #c9a96e; text-decoration: none; margin-right: 16px; }
    .links a:hover { text-decoration: underline; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th { text-align: left; color: #c9a96e; border-bottom: 1px solid #262e3d; padding: 10px 8px; }
    td { border-bottom: 1px solid #1a2130; padding: 10px 8px; vertical-align: top; color: #dde1e8; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .path { white-space: nowrap; }
    .codes { white-space: nowrap; color: #9aa5b5; }
    .method { display: inline-block; font-family: ui-monospace, monospace; font-size: 11px; font-weight: 700; padding: 2px 6px; border-radius: 3px; }
    .m-get { background: #163029; color: #7ce0bd; }
    .m-post { background: #332713; color: #e2c284; }
    footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid #1a2130; font-size: 12px; color: #8c96a6; }
  </style>
</head>
<body>
  <main>
    <div class="meta">Cloud Dynasty \xB7 OpenAPI ${escapeHtml(spec.openapi)} \xB7 v${escapeHtml(spec.info.version)}</div>
    <h1>${escapeHtml(spec.info.title)}</h1>
    <p class="desc">${escapeHtml(spec.info.description)}</p>
    <div class="links">
      <a href="/api/v1/openapi.json">OpenAPI 3.1 JSON</a>
      <a href="/api/v1/signing/public-key">Active Ed25519 Public Key</a>
      <a href="/api/v1/health">Health Status</a>
      <a href="/">\u2190 Back to Workspace</a>
    </div>
    <table>
      <thead>
        <tr><th>Method</th><th>Endpoint</th><th>Group</th><th>Summary</th><th>Status</th></tr>
      </thead>
      <tbody>${rows.join("\n")}</tbody>
    </table>
    <footer>Note: Backward-compatible aliases are also served under <code>/api/*</code>. Outputs are compliance-support artifacts, not legal certification.</footer>
  </main>
</body>
</html>`;
}

// src/techfile/sampleData.ts
var SAMPLE_TRACES_JSONL = `{"event_id": "evt-001", "timestamp": "2026-12-28T08:12:01Z", "source": "inference-service", "category": "inference", "severity": "info", "message": "Model inference completed for session S-8842", "model_version": "v2.3.1", "user_id": "usr-102", "session_id": "S-8842", "latency_ms": 142.5, "confidence": 0.91, "decision": "approve", "input_hash": "a1b2c3d4e5f6", "output_hash": "f6e5d4c3b2a1"}
{"event_id": "evt-002", "timestamp": "2026-12-28T08:12:05Z", "source": "oversight-console", "category": "human_oversight", "severity": "info", "message": "Human reviewer examined output", "user_id": "rev-07", "session_id": "S-8842", "human_action": "approve", "model_version": "v2.3.1"}
{"event_id": "evt-003", "timestamp": "2026-12-28T08:14:22Z", "source": "inference-service", "category": "inference", "severity": "info", "message": "Inference for high-stakes case", "model_version": "v2.3.1", "user_id": "usr-205", "session_id": "S-8849", "latency_ms": 210.0, "confidence": 0.67, "decision": "refer", "risk_flag": true}
{"event_id": "evt-004", "timestamp": "2026-12-28T08:14:40Z", "source": "oversight-console", "category": "override", "severity": "warning", "message": "Operator overrode model recommendation", "user_id": "rev-07", "session_id": "S-8849", "human_action": "override", "decision": "reject", "model_version": "v2.3.1"}
{"event_id": "evt-005", "timestamp": "2026-12-28T08:15:01Z", "source": "security-monitor", "category": "security", "severity": "warning", "message": "Anomalous input pattern detected \u2013 possible adversarial probe", "session_id": "S-8850", "risk_flag": true, "tags": ["adversarial", "input_anomaly"]}
{"event_id": "evt-006", "timestamp": "2026-12-28T08:16:12Z", "source": "inference-service", "category": "error", "severity": "error", "message": "Timeout during model call \u2013 fallback activated", "model_version": "v2.3.1", "session_id": "S-8851", "latency_ms": 5001.0}
{"event_id": "evt-007", "timestamp": "2026-12-28T08:18:00Z", "source": "metrics-collector", "category": "performance", "severity": "info", "message": "Batch accuracy evaluation completed", "model_version": "v2.3.1", "accuracy": 0.943, "error_rate": 0.057, "throughput": 128.4}
{"event_id": "evt-008", "timestamp": "2026-12-28T09:00:00Z", "source": "deployment-service", "category": "model_update", "severity": "info", "message": "Canary deployment of model v2.3.2 started", "model_version": "v2.3.2", "tags": ["canary", "deployment"]}
{"event_id": "evt-009", "timestamp": "2026-12-28T09:05:30Z", "source": "risk-engine", "category": "risk_signal", "severity": "warning", "message": "Elevated false-positive rate detected on demographic subgroup B", "risk_flag": true, "model_version": "v2.3.1", "tags": ["fairness", "drift"]}
{"event_id": "evt-010", "timestamp": "2026-12-28T09:10:00Z", "source": "oversight-console", "category": "human_oversight", "severity": "info", "message": "Emergency stop triggered by supervisor", "user_id": "rev-12", "human_action": "stop", "session_id": "S-8860", "model_version": "v2.3.1"}
{"event_id": "evt-011", "timestamp": "2026-12-28T09:12:00Z", "source": "auth-service", "category": "security", "severity": "info", "message": "Access control check passed for deployer role", "user_id": "dep-03", "tags": ["authz"]}
{"event_id": "evt-012", "timestamp": "2026-12-28T09:15:45Z", "source": "inference-service", "category": "inference", "severity": "info", "message": "Normal inference completed", "model_version": "v2.3.2", "latency_ms": 138.2, "confidence": 0.88, "decision": "approve", "session_id": "S-8861"}
{"event_id": "evt-013", "timestamp": "2026-12-28T09:20:00Z", "source": "audit-logger", "category": "audit", "severity": "info", "message": "Daily audit snapshot generated", "tags": ["audit", "daily"]}
{"event_id": "evt-014", "timestamp": "2026-12-28T09:22:11Z", "source": "data-gateway", "category": "data_access", "severity": "info", "message": "Feature store query for inference batch", "session_id": "S-8862"}
{"event_id": "evt-015", "timestamp": "2026-12-28T09:30:00Z", "source": "health-monitor", "category": "system_health", "severity": "info", "message": "All services healthy \u2013 CPU 42%, memory 61%", "tags": ["health"]}
`;

// src/routes/system.ts
function registerSystemRoutes(router, ctx) {
  router.get("/health", (_req, res) => {
    const keyInfo = getActivePublicKeyInfo();
    res.json({
      status: "ok",
      version: ctx.appVersion,
      signing_key: {
        algorithm: keyInfo.algorithm,
        key_id: keyInfo.key_id,
        key_source: keyInfo.key_source,
        fingerprint_sha256: keyInfo.fingerprint_sha256
      }
    });
  });
  router.get("/enterprise/status", (_req, res) => {
    res.json({
      version: ctx.appVersion,
      signing_provider: getActiveSigningProviderStatus(),
      rate_limiter: {
        mode: ctx.rateLimitStore.mode,
        configured_mode: ctx.rateLimitConfiguredMode,
        ...ctx.rateLimitWarning ? { warning: ctx.rateLimitWarning } : {}
      },
      webhooks: {
        secret_configured: Boolean(process.env.TECHFILE_WEBHOOK_SECRET?.trim()),
        endpoints: ["/api/v1/ingest-otel", "/api/v1/ingest-siem"],
        auth_methods: ["Authorization: Bearer", "X-Techfile-Signature (HMAC-SHA256)"]
      },
      job_queue: ctx.exportJobQueue.getStats(),
      archival_exports: [
        "pdfa (ISO 19005-2 PDF/A-2b: embedded sRGB ICC OutputIntent, subsetted TrueType fonts, XMP pdfaid)"
      ]
    });
  });
  router.get("/openapi.json", (_req, res) => {
    res.json(buildOpenApiSpec());
  });
  router.get("/docs", (_req, res) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.send(buildApiDocsHtml());
  });
  router.get("/sample", (_req, res) => {
    res.json({
      tracesText: SAMPLE_TRACES_JSONL,
      defaults: {
        systemName: "Demo High-Risk AI System",
        systemVersion: "1.0.0",
        provider: "Cloud Dynasty Labs",
        intendedPurpose: "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support."
      }
    });
  });
  router.get("/frameworks", (_req, res) => {
    res.json({
      frameworks: evaluateAllFrameworks([]).map((f) => ({
        framework_id: f.framework_id,
        framework_name: f.framework_name,
        version: f.version,
        source_ref: f.source_ref,
        control_count: f.controls.length,
        disclaimer: f.disclaimer
      }))
    });
  });
}

// src/techfile/parser.ts
import crypto6 from "node:crypto";
import path2 from "node:path";
import YAML from "yaml";
import JSZip from "jszip";
var METRIC_KEYS = /* @__PURE__ */ new Set([
  "latency_ms",
  "latency",
  "accuracy",
  "confidence",
  "score",
  "error_rate",
  "throughput",
  "tokens",
  "duration_ms"
]);
var VALID_EXPLICIT_CATEGORIES = new Set(Object.values(EventCategory));
var TraceParser = class _TraceParser {
  defaultSource;
  eventCounter = 0;
  static CATEGORY_HINTS = {
    ["inference" /* INFERENCE */]: ["inference", "predict", "generate", "llm", "model_call", "completion"],
    ["human_oversight" /* HUMAN_OVERSIGHT */]: ["oversight", "human", "reviewer", "operator", "supervisor"],
    ["decision" /* DECISION */]: ["decision", "classify", "recommend", "prediction"],
    ["override" /* OVERRIDE */]: ["override", "reject", "stop", "halt", "intervene"],
    ["error" /* ERROR */]: ["error", "exception", "fail", "crash", "timeout"],
    ["security" /* SECURITY */]: ["security", "auth", "authz", "attack", "adversarial", "poison", "intrusion", "prompt_injection"],
    ["performance" /* PERFORMANCE */]: ["latency", "throughput", "accuracy", "metric", "performance", "benchmark"],
    ["data_access" /* DATA_ACCESS */]: ["dataset", "feature_store", "feature store", "data_access", "query"],
    ["model_update" /* MODEL_UPDATE */]: ["retrain", "deploy", "deployment", "canary", "rollback", "model_update"],
    ["system_health" /* SYSTEM_HEALTH */]: ["health", "healthy", "uptime", "cpu", "memory"],
    ["risk_signal" /* RISK_SIGNAL */]: ["risk", "anomaly", "drift", "fairness", "bias"],
    ["audit" /* AUDIT */]: ["audit", "snapshot", "archive", "retention"]
  };
  constructor(defaultSource = "unknown") {
    this.defaultSource = defaultSource;
  }
  /**
   * Backward-compatible method returning normalized events only.
   */
  parseText(text, source = "inline", options) {
    return this.ingestText(text, source, options).events;
  }
  parseObjects(objects, source = "objects", options) {
    const redact = Boolean(options?.redactIdentifiers);
    const issues = [];
    const seenIds = /* @__PURE__ */ new Set();
    return objects.map(
      (obj, idx) => this.normalize(obj, source, idx + 1, redact, seenIds, issues)
    );
  }
  /**
   * Full ingestion returning both normalized events and an auditable IngestionReport.
   */
  ingestText(text, source = "inline", options) {
    const redact = Boolean(options?.redactIdentifiers);
    const trimmed = text.trim();
    if (!trimmed) {
      return {
        events: [],
        report: this.buildReport("empty", [source], [], 0, 0, [])
      };
    }
    const format = this.detectFormat(trimmed, options?.formatHint, source);
    const issues = [];
    const seenIds = /* @__PURE__ */ new Set();
    const events = [];
    let totalRecords = 0;
    let malformedRecords = 0;
    if (format === "json") {
      try {
        const parsed = JSON.parse(trimmed);
        const rows = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object" ? [parsed] : null;
        if (!rows) {
          malformedRecords += 1;
          issues.push({
            line: 1,
            source,
            severity: "error",
            reason: "JSON payload must be an object or an array of objects.",
            snippet: trimmed.slice(0, 140)
          });
        } else {
          rows.forEach((item, idx) => {
            totalRecords += 1;
            if (item && typeof item === "object" && !Array.isArray(item)) {
              events.push(
                this.normalize(item, source, idx + 1, redact, seenIds, issues)
              );
            } else {
              malformedRecords += 1;
              issues.push({
                line: idx + 1,
                source,
                severity: "error",
                reason: "JSON array element is not an object.",
                snippet: String(item).slice(0, 140)
              });
            }
          });
        }
      } catch (err) {
        malformedRecords += 1;
        issues.push({
          line: 1,
          source,
          severity: "error",
          reason: `Invalid JSON syntax: ${err instanceof Error ? err.message : "parse error"}`,
          snippet: trimmed.slice(0, 140)
        });
      }
    } else if (format === "csv") {
      const rows = this.parseCsvRows(trimmed);
      if (rows.length < 2) {
        malformedRecords += rows.length;
        issues.push({
          line: 1,
          source,
          severity: "error",
          reason: "CSV input must include a header row and at least one data row.",
          snippet: trimmed.slice(0, 140)
        });
      } else {
        const headers = rows[0].map((h) => h.trim());
        for (let r = 1; r < rows.length; r += 1) {
          const vals = rows[r];
          if (vals.every((v) => v.trim() === "")) continue;
          totalRecords += 1;
          if (vals.length !== headers.length) {
            issues.push({
              line: r + 1,
              source,
              severity: "warning",
              reason: `Column count mismatch: expected ${headers.length}, found ${vals.length}.`,
              snippet: vals.join(",").slice(0, 140)
            });
          }
          const obj = {};
          headers.forEach((h, i) => {
            if (!h) return;
            obj[h] = this.coerceCsvValue(vals[i] ?? "");
          });
          events.push(this.normalize(obj, source, r + 1, redact, seenIds, issues));
        }
      }
    } else if (format === "yaml") {
      try {
        const parsed = YAML.parse(trimmed);
        const rows = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object" ? [parsed] : null;
        if (!rows) {
          malformedRecords += 1;
          issues.push({
            line: 1,
            source,
            severity: "error",
            reason: "YAML content must parse to an object or list of objects.",
            snippet: trimmed.slice(0, 140)
          });
        } else {
          rows.forEach((item, idx) => {
            totalRecords += 1;
            if (item && typeof item === "object" && !Array.isArray(item)) {
              events.push(
                this.normalize(item, source, idx + 1, redact, seenIds, issues)
              );
            } else {
              malformedRecords += 1;
              issues.push({
                line: idx + 1,
                source,
                severity: "error",
                reason: "YAML list entry is not an object.",
                snippet: String(item).slice(0, 140)
              });
            }
          });
        }
      } catch (err) {
        malformedRecords += 1;
        issues.push({
          line: 1,
          source,
          severity: "error",
          reason: `Invalid YAML syntax: ${err instanceof Error ? err.message : "parse error"}`,
          snippet: trimmed.slice(0, 140)
        });
      }
    } else if (format === "xml") {
      const parsedRecords = this.parseSafeXml(trimmed);
      if (parsedRecords.length === 0) {
        malformedRecords += 1;
        issues.push({
          line: 1,
          source,
          severity: "error",
          reason: "No <event>, <record>, <log>, or <entry> elements found in XML input.",
          snippet: trimmed.slice(0, 140)
        });
      } else {
        parsedRecords.forEach((obj, idx) => {
          totalRecords += 1;
          events.push(this.normalize(obj, source, idx + 1, redact, seenIds, issues));
        });
      }
    } else {
      const lines = trimmed.split(/\r?\n/);
      let hasJson = false;
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i].trim();
        if (!line) continue;
        totalRecords += 1;
        if (line.startsWith("{")) {
          try {
            const obj = JSON.parse(line);
            if (obj && typeof obj === "object" && !Array.isArray(obj)) {
              hasJson = true;
              events.push(
                this.normalize(obj, source, i + 1, redact, seenIds, issues)
              );
              continue;
            }
          } catch (err) {
            malformedRecords += 1;
            issues.push({
              line: i + 1,
              source,
              severity: "error",
              reason: `Malformed JSON line preserved as raw record: ${err instanceof Error ? err.message : "syntax error"}`,
              snippet: line.slice(0, 140)
            });
            events.push(this.fromRawMessage(line, source, i + 1));
            continue;
          }
        }
        issues.push({
          line: i + 1,
          source,
          severity: "warning",
          reason: "Unstructured raw log line ingested as fallback event.",
          snippet: line.slice(0, 140)
        });
        events.push(this.fromRawMessage(line, source, i + 1));
      }
      const detected = hasJson ? "jsonl" : "raw_text";
      return {
        events,
        report: this.buildReport(detected, [source], events, totalRecords, malformedRecords, issues)
      };
    }
    return {
      events,
      report: this.buildReport(format, [source], events, totalRecords, malformedRecords, issues)
    };
  }
  /**
   * Safely extract and ingest supported trace files from a ZIP archive buffer.
   * Enforces file-count, path-traversal, and uncompressed-size limits.
   */
  async ingestZipBuffer(buffer, archiveName = "upload.zip", options) {
    const zip = await JSZip.loadAsync(buffer);
    const allEntries = Object.values(zip.files).filter((f) => !f.dir);
    const issues = [];
    const allEvents = [];
    const sourcesProcessed = [];
    let totalRecords = 0;
    let malformedRecords = 0;
    let totalBytes = 0;
    if (allEntries.length > MAX_ZIP_ENTRIES) {
      throw new Error(`ZIP archive contains ${allEntries.length} files (limit: ${MAX_ZIP_ENTRIES}).`);
    }
    const allowedExt = /* @__PURE__ */ new Set([".json", ".jsonl", ".csv", ".yaml", ".yml", ".xml", ".log", ".txt"]);
    for (const entry of allEntries) {
      const rawName = entry.name;
      const normalized = path2.posix.normalize(rawName.replace(/\\/g, "/"));
      if (rawName.includes("..") || rawName.startsWith("/") || rawName.startsWith("\\") || normalized.startsWith("../") || path2.posix.isAbsolute(normalized) || normalized.includes("/../")) {
        issues.push({
          line: 0,
          source: archiveName,
          severity: "error",
          reason: `Rejected unsafe archive entry path: ${entry.name}`,
          snippet: entry.name.slice(0, 140)
        });
        malformedRecords += 1;
        continue;
      }
      const ext = path2.posix.extname(normalized).toLowerCase();
      if (!allowedExt.has(ext)) {
        issues.push({
          line: 0,
          source: normalized,
          severity: "warning",
          reason: `Skipped unsupported file extension '${ext || "(none)"}' inside archive.`,
          snippet: normalized.slice(0, 140)
        });
        continue;
      }
      const content = await entry.async("string");
      totalBytes += Buffer.byteLength(content, "utf-8");
      if (totalBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
        throw new Error(
          `ZIP archive uncompressed content exceeded ${MAX_ZIP_UNCOMPRESSED_BYTES} bytes safety limit.`
        );
      }
      const res = this.ingestText(content, normalized, {
        redactIdentifiers: options?.redactIdentifiers
      });
      sourcesProcessed.push(normalized);
      allEvents.push(...res.events);
      totalRecords += res.report.total_records;
      malformedRecords += res.report.malformed_records;
      issues.push(...res.report.issues);
    }
    return {
      events: allEvents,
      report: this.buildReport(
        "zip",
        sourcesProcessed.length ? sourcesProcessed : [archiveName],
        allEvents,
        totalRecords,
        malformedRecords,
        issues
      )
    };
  }
  detectFormat(trimmed, hint, source = "") {
    const ext = path2.extname(source).toLowerCase();
    const h = (hint || "").toLowerCase();
    if (h === "csv" || ext === ".csv") return "csv";
    if (h === "yaml" || h === "yml" || ext === ".yaml" || ext === ".yml") return "yaml";
    if (h === "xml" || ext === ".xml") return "xml";
    if (h === "jsonl" || ext === ".jsonl") return "jsonl";
    if (h === "json" || ext === ".json") {
      if (trimmed.startsWith("[")) return "json";
      try {
        JSON.parse(trimmed);
        return "json";
      } catch {
        return "jsonl";
      }
    }
    if (trimmed.startsWith("[")) return "json";
    if (trimmed.startsWith("<") && /<\/[a-zA-Z]/.test(trimmed)) return "xml";
    if (trimmed.startsWith("{")) {
      try {
        JSON.parse(trimmed);
        return "json";
      } catch {
        return "jsonl";
      }
    }
    const firstLine = trimmed.split(/\r?\n/)[0] ?? "";
    if (firstLine.includes(",") && /timestamp|event_id|message|category|source/i.test(firstLine)) {
      return "csv";
    }
    if (/^(-\s+[a-zA-Z_]|event_id:|events:|timestamp:)/m.test(trimmed)) {
      return "yaml";
    }
    return "jsonl";
  }
  parseCsvRows(text) {
    const rows = [];
    let currentRow = [];
    let currentCell = "";
    let inQuotes = false;
    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i];
      const next = text[i + 1];
      if (inQuotes) {
        if (ch === '"' && next === '"') {
          currentCell += '"';
          i += 1;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          currentCell += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        currentRow.push(currentCell);
        currentCell = "";
      } else if (ch === "\n") {
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = "";
      } else if (ch === "\r") {
        if (next === "\n") continue;
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = "";
      } else {
        currentCell += ch;
      }
    }
    if (currentCell.length > 0 || currentRow.length > 0) {
      currentRow.push(currentCell);
      rows.push(currentRow);
    }
    return rows;
  }
  coerceCsvValue(raw) {
    const val = raw.trim();
    if (val === "") return void 0;
    if (val === "true") return true;
    if (val === "false") return false;
    if (/^-?\d+(\.\d+)?$/.test(val)) return Number(val);
    return val;
  }
  /**
   * Entity-safe XML record extraction (never processes DTDs or external entities).
   */
  parseSafeXml(xml) {
    const cleaned = xml.replace(/<\?xml[\s\S]*?\?>/gi, "").replace(/<!DOCTYPE[\s\S]*?>/gi, "").replace(/<!--[\s\S]*?-->/g, "");
    const recordRegex = /<(event|record|log|entry)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
    const tagRegex = /<([a-zA-Z0-9_:-]+)\b[^>]*>([\s\S]*?)<\/\1>/g;
    const records = [];
    let match;
    while ((match = recordRegex.exec(cleaned)) !== null) {
      const attrs = match[2] ?? "";
      const body = match[3] ?? "";
      const obj = {};
      const attrRegex = /([a-zA-Z0-9_:-]+)\s*=\s*"([^"]*)"/g;
      let aMatch;
      while ((aMatch = attrRegex.exec(attrs)) !== null) {
        obj[aMatch[1]] = this.coerceCsvValue(this.decodeXmlEntities(aMatch[2]));
      }
      let tMatch;
      tagRegex.lastIndex = 0;
      while ((tMatch = tagRegex.exec(body)) !== null) {
        const key = tMatch[1];
        const val = this.decodeXmlEntities(tMatch[2].trim());
        obj[key] = this.coerceCsvValue(val);
      }
      if (Object.keys(obj).length > 0) {
        records.push(obj);
      }
    }
    return records;
  }
  decodeXmlEntities(text) {
    return text.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
  }
  pseudonymize(value, prefix) {
    if (!value) return value;
    const digest = crypto6.createHash("sha256").update(value).digest("hex").slice(0, 8);
    return `${prefix}-${digest}`;
  }
  normalize(obj, source, lineNumber, redact, seenIds, issues) {
    this.eventCounter += 1;
    const eventId = String(obj.event_id ?? obj.id ?? `evt-${String(this.eventCounter).padStart(6, "0")}`);
    let duplicateOf = null;
    if (seenIds.has(eventId)) {
      duplicateOf = eventId;
      issues.push({
        line: lineNumber,
        source,
        severity: "warning",
        reason: `Duplicate event_id '${eventId}' detected.`,
        snippet: JSON.stringify(obj).slice(0, 120)
      });
    } else {
      seenIds.add(eventId);
    }
    const tsRaw = obj.timestamp ?? obj.time ?? obj["@timestamp"] ?? obj.ts;
    const { timestamp, status: tsStatus, rawTimestamp } = this.parseTsStrict(tsRaw);
    if (tsStatus === "missing") {
      issues.push({
        line: lineNumber,
        source,
        severity: "warning",
        reason: `Event '${eventId}' is missing a timestamp field (not fabricated).`,
        snippet: JSON.stringify(obj).slice(0, 120)
      });
    } else if (tsStatus === "invalid") {
      issues.push({
        line: lineNumber,
        source,
        severity: "warning",
        reason: `Event '${eventId}' has invalid timestamp '${rawTimestamp}'.`,
        snippet: JSON.stringify(obj).slice(0, 120)
      });
    }
    const msg = String(obj.message ?? obj.msg ?? obj.text ?? obj.description ?? "");
    const severity = String(obj.severity ?? obj.level ?? "info").toLowerCase();
    const { category, categorySource } = this.inferCategoryStrict(obj, msg);
    const sourceName = String(obj.source ?? obj.service ?? obj.component ?? source ?? this.defaultSource);
    const metrics = {};
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === "number" && Number.isFinite(v) && METRIC_KEYS.has(k.toLowerCase())) {
        metrics[k] = v;
      }
    }
    const humanActionRaw = obj.human_action ?? obj.action ?? obj.operator_action;
    const humanAction = humanActionRaw ? String(humanActionRaw).toLowerCase() : null;
    const riskRaw = obj.risk_flag ?? obj.is_risk;
    const riskFlag = riskRaw !== void 0 && riskRaw !== null ? Boolean(riskRaw) : null;
    const tags = Array.isArray(obj.tags) ? obj.tags.map((t) => String(t)) : typeof obj.tags === "string" && obj.tags.trim() ? obj.tags.split(/[;|,]/).map((t) => t.trim()).filter(Boolean) : [];
    const rawUserId = obj.user_id ?? obj.user ?? obj.operator_id ?? null;
    const rawSessionId = obj.session_id ?? obj.session ?? null;
    const userId = redact ? this.pseudonymize(rawUserId, "usr") : rawUserId;
    const sessionId = redact ? this.pseudonymize(rawSessionId, "ses") : rawSessionId;
    const safeRaw = redact ? { ...obj } : obj;
    if (redact) {
      if (rawUserId) {
        if ("user_id" in safeRaw) safeRaw.user_id = userId;
        if ("user" in safeRaw) safeRaw.user = userId;
        if ("operator_id" in safeRaw) safeRaw.operator_id = userId;
      }
      if (rawSessionId) {
        if ("session_id" in safeRaw) safeRaw.session_id = sessionId;
        if ("session" in safeRaw) safeRaw.session = sessionId;
      }
    }
    const baseEvent = {
      event_id: eventId,
      timestamp,
      timestamp_status: tsStatus,
      raw_timestamp: rawTimestamp,
      source: sourceName,
      category,
      category_source: categorySource,
      severity,
      message: msg || JSON.stringify(safeRaw).slice(0, 500),
      raw: safeRaw,
      user_id: userId,
      session_id: sessionId,
      model_version: obj.model_version ?? obj.model ?? obj.version ?? null,
      input_hash: obj.input_hash ?? this.maybeHash(obj.input),
      output_hash: obj.output_hash ?? this.maybeHash(obj.output),
      decision: obj.decision ?? obj.result ?? obj.prediction ?? null,
      human_action: humanAction,
      risk_flag: riskFlag,
      metrics,
      tags,
      duplicate_of: duplicateOf
    };
    return {
      ...baseEvent,
      event_hash: computeEventHash(baseEvent)
    };
  }
  fromRawMessage(line, source, lineNumber) {
    this.eventCounter += 1;
    const baseEvent = {
      event_id: `raw-${String(this.eventCounter).padStart(6, "0")}`,
      timestamp: "",
      timestamp_status: "missing",
      raw_timestamp: null,
      source,
      category: "other" /* OTHER */,
      category_source: "fallback",
      severity: "info",
      message: line.slice(0, 1e3),
      raw: { raw_line: line, line_number: lineNumber },
      metrics: {},
      tags: ["raw_unstructured"]
    };
    return {
      ...baseEvent,
      event_hash: computeEventHash(baseEvent)
    };
  }
  parseTsStrict(value) {
    if (value === void 0 || value === null || String(value).trim() === "") {
      return { timestamp: "", status: "missing", rawTimestamp: null };
    }
    if (typeof value === "number" && Number.isFinite(value)) {
      const ms = value > 1e12 ? value : value * 1e3;
      const d2 = new Date(ms);
      if (Number.isNaN(d2.getTime())) {
        return { timestamp: "", status: "invalid", rawTimestamp: String(value) };
      }
      return { timestamp: d2.toISOString(), status: "valid", rawTimestamp: String(value) };
    }
    const str = String(value).trim();
    const d = new Date(str);
    if (Number.isNaN(d.getTime())) {
      return { timestamp: "", status: "invalid", rawTimestamp: str };
    }
    return { timestamp: d.toISOString(), status: "valid", rawTimestamp: str };
  }
  /**
   * Stricter category classification:
   * 1. Exact normalized match on explicit category/type fields.
   * 2. Word-boundary matching on message + tags (never matching JSON keys like input_hash).
   */
  inferCategoryStrict(obj, msg) {
    const explicit = obj.category ?? obj.type ?? obj.event_type;
    if (explicit !== void 0 && explicit !== null && String(explicit).trim() !== "") {
      const normalized = String(explicit).trim().toLowerCase().replace(/[\s-]+/g, "_");
      if (VALID_EXPLICIT_CATEGORIES.has(normalized)) {
        return { category: normalized, categorySource: "explicit" };
      }
    }
    const tagsText = Array.isArray(obj.tags) ? obj.tags.join(" ") : String(obj.tags ?? "");
    const searchText = `${msg} ${tagsText} ${String(explicit ?? "")}`.toLowerCase();
    let bestCat = "other" /* OTHER */;
    let bestScore = 0;
    for (const [cat, hints] of Object.entries(_TraceParser.CATEGORY_HINTS)) {
      let score = 0;
      for (const hint of hints) {
        const escaped = hint.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const re = new RegExp(`\\b${escaped}\\b`, "i");
        if (re.test(searchText)) {
          score += 1;
        }
      }
      if (score > bestScore) {
        bestScore = score;
        bestCat = cat;
      }
    }
    if (bestScore > 0) {
      return { category: bestCat, categorySource: "heuristic" };
    }
    return { category: "other" /* OTHER */, categorySource: "fallback" };
  }
  buildReport(detected_format, sources_processed, events, total_records, malformed_records, issues) {
    const duplicate_count = events.filter((e) => Boolean(e.duplicate_of)).length;
    const missing_timestamp_count = events.filter((e) => e.timestamp_status === "missing").length;
    const invalid_timestamp_count = events.filter((e) => e.timestamp_status === "invalid").length;
    const schema_warnings_count = issues.filter((i) => i.severity === "warning").length;
    let quality_score = 100;
    if (total_records === 0) {
      quality_score = 0;
    } else {
      const malformedPenalty = malformed_records / total_records * 40;
      const tsPenalty = (missing_timestamp_count + invalid_timestamp_count) / total_records * 25;
      const dupPenalty = duplicate_count / total_records * 20;
      const fallbackPenalty = events.filter((e) => e.category_source === "fallback").length / total_records * 15;
      quality_score = Math.max(
        0,
        Math.round(100 - malformedPenalty - tsPenalty - dupPenalty - fallbackPenalty)
      );
    }
    return {
      detected_format,
      sources_processed,
      total_records,
      valid_records: events.length - malformed_records > 0 ? events.length : Math.max(0, total_records - malformed_records),
      malformed_records,
      duplicate_count,
      missing_timestamp_count,
      invalid_timestamp_count,
      schema_warnings_count,
      quality_score,
      quality_formula: "100 - (40% malformed ratio) - (25% missing/invalid timestamp ratio) - (20% duplicate ID ratio) - (15% unclassified fallback ratio)",
      issues: issues.slice(0, 100)
    };
  }
  maybeHash(value) {
    if (value === void 0 || value === null) return null;
    try {
      return crypto6.createHash("sha256").update(JSON.stringify(value)).digest("hex").slice(0, 16);
    } catch {
      return null;
    }
  }
};

// src/techfile/streaming.ts
import readline from "node:readline";
var DEFAULT_MAX_STREAM_BYTES = 50 * 1024 * 1024;
var DEFAULT_MAX_STREAM_RECORDS = 5e4;
function parseCsvLine(line) {
  const fields = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      fields.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  fields.push(cur);
  return fields;
}
async function ingestTraceStream(stream, options = {}) {
  const format = options.format ?? "jsonl";
  const sourceName = options.sourceName ?? `stream.${format}`;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_STREAM_BYTES;
  const maxRecords = options.maxRecords ?? DEFAULT_MAX_STREAM_RECORDS;
  const parser = new TraceParser();
  const events = [];
  const seenIds = /* @__PURE__ */ new Set();
  const issues = [];
  let bytesRead = 0;
  let lineNumber = 0;
  let malformed = 0;
  let duplicates = 0;
  let missingTs = 0;
  let invalidTs = 0;
  let truncated = false;
  let csvHeaders = null;
  const pushEvent = (ev, lineNo, snippet) => {
    if (seenIds.has(ev.event_id)) {
      ev.duplicate_of = ev.event_id;
      duplicates += 1;
      if (issues.length < 200) {
        issues.push({
          line: lineNo,
          source: sourceName,
          severity: "warning",
          reason: `Duplicate event_id '${ev.event_id}' detected.`,
          snippet: snippet.slice(0, 140)
        });
      }
    } else {
      seenIds.add(ev.event_id);
    }
    if (ev.timestamp_status === "missing") missingTs += 1;
    if (ev.timestamp_status === "invalid") invalidTs += 1;
    events.push(ev);
  };
  stream.on("data", (chunk) => {
    bytesRead += typeof chunk === "string" ? Buffer.byteLength(chunk, "utf-8") : chunk.length;
    if (bytesRead > maxBytes) {
      truncated = true;
      stream.destroy(new Error(`Stream exceeds maximum size limit (${maxBytes} bytes).`));
    }
  });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  for await (const rawLine of rl) {
    lineNumber += 1;
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (events.length >= maxRecords) {
      truncated = true;
      if (issues.length < 200) {
        issues.push({
          line: lineNumber,
          source: sourceName,
          severity: "warning",
          reason: `Stream record limit (${maxRecords}) reached; remaining lines were not ingested.`,
          snippet: trimmed.slice(0, 120)
        });
      }
      rl.close();
      break;
    }
    if (format === "csv") {
      if (!csvHeaders) {
        csvHeaders = parseCsvLine(trimmed).map((h) => h.trim());
        continue;
      }
      const cols = parseCsvLine(trimmed);
      const obj = {};
      csvHeaders.forEach((h, idx) => {
        if (!h) return;
        const raw = (cols[idx] ?? "").trim();
        if (raw === "") return;
        if (raw === "true") obj[h] = true;
        else if (raw === "false") obj[h] = false;
        else if (/^-?\d+(\.\d+)?$/.test(raw)) obj[h] = Number(raw);
        else obj[h] = raw;
      });
      const [ev] = parser.parseObjects([obj], sourceName, {
        redactIdentifiers: options.redactIdentifiers ?? true
      });
      if (ev) {
        pushEvent(ev, lineNumber, trimmed);
      }
    } else {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const [ev] = parser.parseObjects([parsed], sourceName, {
            redactIdentifiers: options.redactIdentifiers ?? true
          });
          if (ev) {
            pushEvent(ev, lineNumber, trimmed);
          }
        } else {
          malformed += 1;
          if (issues.length < 200) {
            issues.push({
              line: lineNumber,
              source: sourceName,
              severity: "error",
              reason: "JSON line is not an object record.",
              snippet: trimmed.slice(0, 140)
            });
          }
        }
      } catch {
        malformed += 1;
        if (issues.length < 200) {
          issues.push({
            line: lineNumber,
            source: sourceName,
            severity: "error",
            reason: "Malformed JSON record preserved as issue.",
            snippet: trimmed.slice(0, 140)
          });
        }
      }
    }
  }
  const total = events.length + malformed;
  const penalty = total > 0 ? (malformed * 1 + duplicates * 0.35 + invalidTs * 0.4 + missingTs * 0.25) / total * 100 : 0;
  const qualityScore = total > 0 ? Math.max(0, Math.round(100 - penalty)) : 0;
  return {
    events,
    bytesRead,
    truncated,
    report: {
      detected_format: format,
      sources_processed: [sourceName],
      total_records: total,
      valid_records: events.length,
      malformed_records: malformed,
      duplicate_count: duplicates,
      missing_timestamp_count: missingTs,
      invalid_timestamp_count: invalidTs,
      schema_warnings_count: duplicates + missingTs + invalidTs,
      quality_score: qualityScore,
      quality_formula: "100 - ((malformed\xD71.0 + invalid_ts\xD70.4 + duplicate\xD70.35 + missing_ts\xD70.25) / total) \xD7 100",
      issues
    }
  };
}

// src/routes/ingestion.ts
function registerIngestionRoutes(router, ctx) {
  router.post("/generate", (req, res) => {
    const validated = validateGenerateBody(req.body);
    if (!validated.ok) {
      res.status(400).json({ error: validated.error });
      return;
    }
    try {
      const d = validated.data;
      const parser = new TraceParser();
      const { events, report } = parser.ingestText(d.tracesText, d.sourceName, {
        redactIdentifiers: d.redactIdentifiers,
        formatHint: d.formatHint
      });
      res.json(ctx.buildBundle(events, report, d));
    } catch (err) {
      console.error("[TECHFILE GENERATE ERROR]", err);
      res.status(500).json({ error: "Failed to process traces and build technical file." });
    }
  });
  router.post("/ingest-stream", async (req, res) => {
    try {
      const formatParam = String(req.query.format ?? "jsonl").toLowerCase();
      const format = formatParam === "csv" ? "csv" : "jsonl";
      const redactIdentifiers = String(req.query.redact ?? "true") !== "false";
      const sourceName = sanitizeString(req.query.sourceName, `stream.${format}`, 80);
      const { events, report, bytesRead, truncated } = await ingestTraceStream(req, {
        format,
        sourceName,
        redactIdentifiers
      });
      const bundle = ctx.buildBundle(events, report, {
        systemName: sanitizeString(req.query.systemName, "Streamed AI System", 160),
        systemVersion: sanitizeString(req.query.systemVersion, "1.0.0", 48),
        provider: sanitizeString(req.query.provider, "Cloud Dynasty Labs", 160),
        intendedPurpose: sanitizeString(
          req.query.intendedPurpose,
          "Stream-ingested EU AI Act technical documentation draft.",
          1e3
        ),
        redactIdentifiers
      });
      res.json({
        ...bundle,
        stream_meta: {
          bytes_read: bytesRead,
          truncated,
          format
        }
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to stream-ingest trace log.";
      const status = /maximum size limit/i.test(msg) ? 413 : 400;
      res.status(status).json({ error: msg });
    }
  });
  router.post("/ingest-zip", async (req, res) => {
    try {
      const b = req.body ?? {};
      const zipBase64 = typeof b.zipBase64 === "string" ? b.zipBase64 : "";
      if (!zipBase64) {
        res.status(400).json({ error: "Missing zipBase64 archive payload." });
        return;
      }
      if (zipBase64.length > MAX_ZIP_BASE64_BYTES) {
        res.status(413).json({ error: "ZIP archive exceeds maximum allowed upload size." });
        return;
      }
      const buffer = Buffer.from(zipBase64, "base64");
      const parser = new TraceParser();
      const archiveName = sanitizeDownloadFilename(b.fileName, "archive") + ".zip";
      const redactIdentifiers = b.redactIdentifiers === void 0 ? true : Boolean(b.redactIdentifiers);
      const { events, report } = await parser.ingestZipBuffer(buffer, archiveName, {
        redactIdentifiers
      });
      res.json(
        ctx.buildBundle(events, report, {
          systemName: sanitizeString(b.systemName, "Demo High-Risk AI System", 160),
          systemVersion: sanitizeString(b.systemVersion, "1.0.0", 48),
          provider: sanitizeString(b.provider, "Cloud Dynasty Labs", 160),
          intendedPurpose: sanitizeString(
            b.intendedPurpose,
            "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
            1e3
          ),
          redactIdentifiers
        })
      );
    } catch (err) {
      const msg = err instanceof Error && /ZIP archive|safety limit|files \(limit/.test(err.message) ? err.message : "Failed to extract and ingest ZIP archive.";
      res.status(400).json({ error: msg });
    }
  });
}

// src/routes/crypto.ts
function registerCryptoRoutes(router, ctx) {
  router.get("/signing/public-key", (_req, res) => {
    res.json(getActivePublicKeyInfo());
  });
  router.post("/verify", (req, res) => {
    try {
      const b = req.body ?? {};
      let packet;
      if (b.evidencePacket !== void 0) {
        const checked = validateEvidencePacketPayload(b.evidencePacket);
        if (!checked.ok) {
          res.status(checked.status).json({ error: checked.error });
          return;
        }
        packet = checked.packet;
      } else if (typeof b.fileId === "string") {
        packet = ctx.generatedFiles.get(b.fileId)?.evidence_packet ?? void 0;
      }
      if (!packet) {
        res.status(400).json({ error: "Provide a valid evidencePacket object or stored fileId." });
        return;
      }
      const allowLegacyWithoutChain = b.allowLegacyWithoutChain === true;
      res.json(verifyEvidencePacket(packet, { allowLegacyWithoutChain }));
    } catch {
      res.status(400).json({ error: "Failed to verify evidence packet integrity." });
    }
  });
  router.post("/sign", async (req, res) => {
    try {
      const b = req.body ?? {};
      let packet;
      if (b.evidencePacket !== void 0) {
        const checked = validateEvidencePacketPayload(b.evidencePacket);
        if (!checked.ok) {
          res.status(checked.status).json({ error: checked.error });
          return;
        }
        packet = checked.packet;
      } else if (typeof b.fileId === "string") {
        packet = ctx.generatedFiles.get(b.fileId)?.evidence_packet ?? void 0;
      }
      if (!packet) {
        res.status(400).json({ error: "Provide a valid evidencePacket object or stored fileId to sign." });
        return;
      }
      const envelope = await signEvidenceManifestWithProvider(packet);
      res.json(envelope);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to sign evidence packet manifest.";
      const status = /Invalid GCP KMS|Invalid AWS KMS|configured without|Google service account/i.test(msg) ? 503 : /External KMS|GCP Cloud KMS|AWS KMS|Google OAuth|GCE metadata/i.test(msg) ? 502 : 500;
      res.status(status).json({ error: msg });
    }
  });
  router.post("/verify-signature", (req, res) => {
    try {
      const b = req.body ?? {};
      const checked = validateEvidencePacketPayload(b.evidencePacket);
      if (!checked.ok) {
        res.status(checked.status).json({ error: checked.error });
        return;
      }
      const envelope = b.signatureEnvelope;
      if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
        res.status(400).json({ error: "Provide both evidencePacket and signatureEnvelope objects." });
        return;
      }
      res.json(verifyEvidenceManifestSignature(checked.packet, envelope));
    } catch {
      res.status(400).json({ error: "Failed to verify detached cryptographic signature." });
    }
  });
}

// src/routes/exports.ts
var SUPPORTED_EXPORT_FORMATS = /* @__PURE__ */ new Set([
  "md",
  "json",
  "csv",
  "risks-csv",
  "gaps-csv",
  "docx",
  "pdf",
  "pdfa",
  "risk-pdf",
  "audit-pdf"
]);
function resolveExportInputs(req, ctx) {
  let tf;
  if (req.body?.technicalFile) {
    if (!validateTechnicalFilePayload(req.body.technicalFile)) {
      return { ok: false, error: "Invalid technicalFile payload structure." };
    }
    tf = req.body.technicalFile;
  } else if (typeof req.body?.fileId === "string") {
    tf = ctx.generatedFiles.get(req.body.fileId);
  }
  if (!tf) {
    return { ok: false, error: "Missing technicalFile payload or fileId." };
  }
  const risksValidation = validateRisksPayload(req.body?.risks);
  if (!risksValidation.ok) {
    return { ok: false, error: risksValidation.error };
  }
  const notesValidation = validateOversightNotesPayload(req.body?.oversightNotes);
  if (!notesValidation.ok) {
    return { ok: false, error: notesValidation.error };
  }
  return {
    ok: true,
    technicalFile: tf,
    risks: risksValidation.risks,
    oversightNotes: notesValidation.notes
  };
}
function registerExportRoutes(router, ctx) {
  router.post("/export/:format", async (req, res) => {
    try {
      const format = String(req.params.format || "").toLowerCase();
      if (!SUPPORTED_EXPORT_FORMATS.has(format)) {
        res.status(400).json({ error: `Unsupported export format: ${sanitizeDownloadFilename(format)}` });
        return;
      }
      const resolved = resolveExportInputs(req, ctx);
      if (!resolved.ok) {
        res.status(400).json({ error: resolved.error });
        return;
      }
      const artifact = await ctx.renderExportArtifact(
        format,
        resolved.technicalFile,
        resolved.risks,
        resolved.oversightNotes
      );
      if (!artifact) {
        res.status(400).json({ error: `Unsupported export format: ${sanitizeDownloadFilename(format)}` });
        return;
      }
      res.setHeader("Content-Type", artifact.contentType);
      res.setHeader("Content-Disposition", `attachment; filename="${artifact.filename}"`);
      res.send(artifact.buffer);
    } catch (err) {
      console.error("[TECHFILE EXPORT ERROR]", err);
      res.status(500).json({ error: "Failed to generate requested export report." });
    }
  });
  router.post("/jobs/export/:format", (req, res) => {
    const format = String(req.params.format || "").toLowerCase();
    if (!SUPPORTED_EXPORT_FORMATS.has(format)) {
      res.status(400).json({ error: `Unsupported export format: ${sanitizeDownloadFilename(format)}` });
      return;
    }
    const resolved = resolveExportInputs(req, ctx);
    if (!resolved.ok) {
      res.status(400).json({ error: resolved.error });
      return;
    }
    const job = ctx.exportJobQueue.enqueue(format, async () => {
      const artifact = await ctx.renderExportArtifact(
        format,
        resolved.technicalFile,
        resolved.risks,
        resolved.oversightNotes
      );
      if (!artifact) {
        throw new Error(`Unsupported export format: ${format}`);
      }
      return artifact;
    });
    res.status(202).json({
      ...job,
      status_url: `/api/v1/jobs/${job.job_id}`,
      download_url: `/api/v1/jobs/${job.job_id}/download`
    });
  });
  router.get("/jobs/:jobId", (req, res) => {
    const info = ctx.exportJobQueue.getInfo(sanitizeDownloadFilename(req.params.jobId, ""));
    if (!info) {
      res.status(404).json({ error: "Export job not found or expired." });
      return;
    }
    res.json(info);
  });
  router.get("/jobs/:jobId/download", (req, res) => {
    const artifact = ctx.exportJobQueue.getArtifact(sanitizeDownloadFilename(req.params.jobId, ""));
    if (!artifact) {
      res.status(404).json({ error: "Export job not found or expired." });
      return;
    }
    if (artifact.status === "failed") {
      res.status(500).json({ error: artifact.error ?? "Background export job failed." });
      return;
    }
    if (artifact.status !== "completed" || !artifact.buffer) {
      res.status(409).json({ error: `Export job is still ${artifact.status}.` });
      return;
    }
    res.setHeader("Content-Type", artifact.contentType ?? "application/octet-stream");
    const safeDownloadName = (artifact.filename ?? "export.bin").replace(/[^a-zA-Z0-9._-]/g, "").slice(0, 96) || "export.bin";
    res.setHeader("Content-Disposition", `attachment; filename="${safeDownloadName}"`);
    res.send(artifact.buffer);
  });
}

// src/techfile/rulePacks.ts
var RULE_PACK_SCHEMA = "techfile_builder_rule_pack_v1";
var MAX_RULES_PER_PACK = 200;
var MAX_KEYWORDS_PER_RULE = 30;
var VALID_SEVERITIES = /* @__PURE__ */ new Set(["low", "medium", "high", "critical"]);
function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}
function cleanStringList(raw, maxItems, maxLen) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim().slice(0, maxLen);
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
    if (out.length >= maxItems) break;
  }
  return out;
}
function validateRulePack(input) {
  if (!isPlainObject(input)) {
    return { ok: false, error: "Rule pack must be a JSON object." };
  }
  const packId = typeof input.pack_id === "string" && input.pack_id.trim() ? input.pack_id.trim().slice(0, 64) : "";
  const name = typeof input.name === "string" && input.name.trim() ? input.name.trim().slice(0, 140) : "";
  const version = typeof input.version === "string" && input.version.trim() ? input.version.trim().slice(0, 32) : "";
  if (!packId || !name || !version) {
    return { ok: false, error: "Rule pack requires non-empty pack_id, name, and version strings." };
  }
  if (!Array.isArray(input.rules) || input.rules.length === 0) {
    return { ok: false, error: "Rule pack must include a non-empty rules array." };
  }
  if (input.rules.length > MAX_RULES_PER_PACK) {
    return {
      ok: false,
      error: `Rule pack exceeds maximum limit of ${MAX_RULES_PER_PACK} rules.`
    };
  }
  const seenIds = /* @__PURE__ */ new Set();
  const rules = [];
  for (let i = 0; i < input.rules.length; i += 1) {
    const raw = input.rules[i];
    if (!isPlainObject(raw)) {
      return { ok: false, error: `Rule at index ${i} must be an object.` };
    }
    const ruleId = typeof raw.rule_id === "string" ? raw.rule_id.trim().slice(0, 64) : "";
    const title = typeof raw.title === "string" ? raw.title.trim().slice(0, 160) : "";
    const articleRef = typeof raw.article_ref === "string" ? raw.article_ref.trim().slice(0, 120) : "";
    const severityRaw = typeof raw.severity === "string" ? raw.severity.trim().toLowerCase() : "";
    if (!ruleId || !title || !articleRef) {
      return {
        ok: false,
        error: `Rule at index ${i} requires non-empty rule_id, title, and article_ref.`
      };
    }
    if (seenIds.has(ruleId)) {
      return { ok: false, error: `Duplicate rule_id "${ruleId}" in rule pack.` };
    }
    seenIds.add(ruleId);
    if (!VALID_SEVERITIES.has(severityRaw)) {
      return {
        ok: false,
        error: `Rule "${ruleId}" has invalid severity "${severityRaw}". Use low, medium, high, or critical.`
      };
    }
    const categories = cleanStringList(raw.categories, MAX_KEYWORDS_PER_RULE, 64);
    const keywords = cleanStringList(raw.keywords, MAX_KEYWORDS_PER_RULE, 80);
    if (categories.length === 0 && keywords.length === 0) {
      return {
        ok: false,
        error: `Rule "${ruleId}" must define at least one category or keyword matcher.`
      };
    }
    rules.push({
      rule_id: ruleId,
      title,
      article_ref: articleRef,
      ...typeof raw.annex_section === "string" && raw.annex_section.trim() ? { annex_section: raw.annex_section.trim().slice(0, 120) } : {},
      severity: severityRaw,
      ...categories.length > 0 ? { categories } : {},
      ...keywords.length > 0 ? { keywords } : {},
      ...typeof raw.description === "string" && raw.description.trim() ? { description: raw.description.trim().slice(0, 500) } : {}
    });
  }
  return {
    ok: true,
    pack: {
      schema: RULE_PACK_SCHEMA,
      pack_id: packId,
      name,
      version,
      ...typeof input.description === "string" && input.description.trim() ? { description: input.description.trim().slice(0, 500) } : {},
      rules
    }
  };
}
function normalizedListKey(items) {
  return [...items ?? []].map((s) => s.toLowerCase()).sort().join("|");
}
function diffRulePacks(base, next) {
  const baseMap = new Map(base.rules.map((r) => [r.rule_id, r]));
  const nextMap = new Map(next.rules.map((r) => [r.rule_id, r]));
  const added = [];
  const removed = [];
  const modified = [];
  let unchanged = 0;
  for (const r of next.rules) {
    if (!baseMap.has(r.rule_id)) {
      added.push(r);
    }
  }
  for (const b of base.rules) {
    const n = nextMap.get(b.rule_id);
    if (!n) {
      removed.push(b);
      continue;
    }
    const changes = [];
    if (b.title !== n.title) changes.push("title");
    if (b.article_ref !== n.article_ref) changes.push("article_ref");
    if ((b.annex_section ?? "") !== (n.annex_section ?? "")) changes.push("annex_section");
    if (b.severity !== n.severity) changes.push("severity");
    if ((b.description ?? "") !== (n.description ?? "")) changes.push("description");
    if (normalizedListKey(b.categories) !== normalizedListKey(n.categories)) {
      changes.push("categories");
    }
    if (normalizedListKey(b.keywords) !== normalizedListKey(n.keywords)) {
      changes.push("keywords");
    }
    if (changes.length > 0) {
      modified.push({ rule_id: b.rule_id, changes, before: b, after: n });
    } else {
      unchanged += 1;
    }
  }
  return {
    base_pack: {
      pack_id: base.pack_id,
      name: base.name,
      version: base.version,
      rule_count: base.rules.length
    },
    next_pack: {
      pack_id: next.pack_id,
      name: next.name,
      version: next.version,
      rule_count: next.rules.length
    },
    added,
    removed,
    modified,
    unchanged_count: unchanged,
    summary: `+${added.length} added, -${removed.length} removed, ~${modified.length} modified, ${unchanged} unchanged`
  };
}

// src/techfile/drift.ts
function asFiniteNumber(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function round2(n) {
  return Math.round(n * 100) / 100;
}
function extractSnapshotFromTechnicalFile(tf, labelOverride) {
  const ep = tf.evidence_packet;
  const stats = ep?.summary_stats ?? {};
  const totalEvents = asFiniteNumber(stats.total_events) ?? 0;
  const categories = stats.categories && typeof stats.categories === "object" && !Array.isArray(stats.categories) ? stats.categories : {};
  const errorCount = asFiniteNumber(stats.error_count) ?? asFiniteNumber(stats.errors) ?? asFiniteNumber(categories.error) ?? 0;
  const riskFlags = asFiniteNumber(stats.risk_flags) ?? 0;
  const oversightActions = asFiniteNumber(stats.oversight_actions) ?? 0;
  let avgCompleteness = null;
  let openGaps = 0;
  let addressedGaps = 0;
  if (Array.isArray(tf.sections) && tf.sections.length > 0) {
    const sum = tf.sections.reduce((acc, s) => acc + (asFiniteNumber(s.completeness) ?? 0), 0);
    avgCompleteness = round2(sum / tf.sections.length * 100);
    for (const s of tf.sections) {
      const addr = new Set(s.addressed_gaps ?? []);
      for (const g of s.gaps ?? []) {
        if (addr.has(g)) addressedGaps += 1;
        else openGaps += 1;
      }
    }
  }
  const rawModels = Array.isArray(stats.unique_model_versions) ? stats.unique_model_versions : Array.isArray(stats.model_versions) ? stats.model_versions : [];
  const models = rawModels.filter(
    (m) => typeof m === "string" && m.trim().length > 0
  );
  return {
    label: labelOverride?.trim() || `${tf.system_name} (${tf.file_id})`,
    file_id: tf.file_id,
    system_version: tf.system_version,
    generated_at: tf.generated_at,
    total_events: totalEvents,
    error_count: errorCount,
    error_rate_pct: totalEvents > 0 ? round2(errorCount / totalEvents * 100) : null,
    risk_flags: riskFlags,
    oversight_actions: oversightActions,
    evidence_items: ep?.items?.length ?? 0,
    avg_section_completeness_pct: avgCompleteness,
    open_gaps: openGaps,
    addressed_gaps: addressedGaps,
    avg_latency_ms: asFiniteNumber(stats.avg_latency_ms),
    avg_confidence: asFiniteNumber(stats.avg_confidence),
    model_versions: Array.from(new Set(models)).sort()
  };
}
function buildDelta(metric, label, baseline, candidate, direction, tolerance = 0) {
  if (baseline === null || candidate === null) {
    return { metric, label, baseline, candidate, delta: null, status: "unavailable" };
  }
  const delta = round2(candidate - baseline);
  if (Math.abs(delta) <= tolerance || direction === "neutral") {
    return { metric, label, baseline, candidate, delta, status: "stable" };
  }
  const isPositive = delta > 0;
  const improved = direction === "higher_better" ? isPositive : !isPositive;
  return {
    metric,
    label,
    baseline,
    candidate,
    delta,
    status: improved ? "improved" : "regressed"
  };
}
function compareBatchSnapshots(baseline, candidate) {
  const deltas = [
    buildDelta("total_events", "Total events", baseline.total_events, candidate.total_events, "neutral"),
    buildDelta("evidence_items", "Evidence items", baseline.evidence_items, candidate.evidence_items, "higher_better"),
    buildDelta("error_rate_pct", "Error rate (%)", baseline.error_rate_pct, candidate.error_rate_pct, "lower_better", 0.5),
    buildDelta("risk_flags", "Risk flags", baseline.risk_flags, candidate.risk_flags, "lower_better"),
    buildDelta("oversight_actions", "Oversight actions", baseline.oversight_actions, candidate.oversight_actions, "neutral"),
    buildDelta(
      "avg_section_completeness_pct",
      "Avg Annex IV coverage (%)",
      baseline.avg_section_completeness_pct,
      candidate.avg_section_completeness_pct,
      "higher_better",
      0.5
    ),
    buildDelta("open_gaps", "Open documentation gaps", baseline.open_gaps, candidate.open_gaps, "lower_better"),
    buildDelta("avg_latency_ms", "Avg latency (ms)", baseline.avg_latency_ms, candidate.avg_latency_ms, "lower_better", 15),
    buildDelta("avg_confidence", "Avg confidence", baseline.avg_confidence, candidate.avg_confidence, "higher_better", 0.01)
  ];
  const baseModels = new Set(baseline.model_versions);
  const candModels = new Set(candidate.model_versions);
  const modelsAdded = candidate.model_versions.filter((m) => !baseModels.has(m));
  const modelsRemoved = baseline.model_versions.filter((m) => !candModels.has(m));
  const alerts = [];
  const errDelta = deltas.find((d) => d.metric === "error_rate_pct");
  if (errDelta?.status === "regressed" && errDelta.delta !== null) {
    alerts.push({
      severity: errDelta.delta >= 5 ? "critical" : "warning",
      metric: "error_rate_pct",
      message: `Error rate increased by +${errDelta.delta}% (${errDelta.baseline}% \u2192 ${errDelta.candidate}%).`
    });
  }
  const riskDelta = deltas.find((d) => d.metric === "risk_flags");
  if (riskDelta?.status === "regressed" && riskDelta.delta !== null) {
    alerts.push({
      severity: riskDelta.delta >= 3 ? "critical" : "warning",
      metric: "risk_flags",
      message: `Risk flags increased by +${riskDelta.delta} (${riskDelta.baseline} \u2192 ${riskDelta.candidate}).`
    });
  }
  const gapDelta = deltas.find((d) => d.metric === "open_gaps");
  if (gapDelta?.status === "regressed" && gapDelta.delta !== null) {
    alerts.push({
      severity: "warning",
      metric: "open_gaps",
      message: `Open Annex IV documentation gaps rose by +${gapDelta.delta}.`
    });
  }
  const latDelta = deltas.find((d) => d.metric === "avg_latency_ms");
  if (latDelta?.status === "regressed" && latDelta.delta !== null) {
    alerts.push({
      severity: "warning",
      metric: "avg_latency_ms",
      message: `Average latency increased by +${latDelta.delta} ms.`
    });
  }
  const confDelta = deltas.find((d) => d.metric === "avg_confidence");
  if (confDelta?.status === "regressed" && confDelta.delta !== null) {
    alerts.push({
      severity: "warning",
      metric: "avg_confidence",
      message: `Average confidence decreased by ${confDelta.delta}.`
    });
  }
  if (modelsAdded.length > 0 || modelsRemoved.length > 0) {
    alerts.push({
      severity: "info",
      metric: "model_versions",
      message: `Model set changed (added: ${modelsAdded.join(", ") || "none"}; removed: ${modelsRemoved.join(", ") || "none"}).`
    });
  }
  const regressedCount = deltas.filter((d) => d.status === "regressed").length;
  const improvedCount = deltas.filter((d) => d.status === "improved").length;
  const overallStatus = regressedCount > improvedCount ? "regressed" : improvedCount > regressedCount ? "improved" : "stable";
  return {
    baseline,
    candidate,
    deltas,
    models_added: modelsAdded,
    models_removed: modelsRemoved,
    alerts,
    overall_status: overallStatus
  };
}

// src/routes/governance.ts
function registerGovernanceRoutes(router) {
  router.post("/rule-packs/validate", (req, res) => {
    const validated = validateRulePack(req.body?.rulePack ?? req.body);
    if (!validated.ok) {
      res.status(400).json({ valid: false, error: validated.error });
      return;
    }
    res.json({
      valid: true,
      pack: validated.pack,
      rule_count: validated.pack.rules.length
    });
  });
  router.post("/rule-packs/diff", (req, res) => {
    const b = req.body ?? {};
    const baseCheck = validateRulePack(b.base);
    if (!baseCheck.ok) {
      res.status(400).json({ error: `Invalid base rule pack: ${baseCheck.error}` });
      return;
    }
    const nextCheck = validateRulePack(b.next);
    if (!nextCheck.ok) {
      res.status(400).json({ error: `Invalid next rule pack: ${nextCheck.error}` });
      return;
    }
    res.json(diffRulePacks(baseCheck.pack, nextCheck.pack));
  });
  router.post("/drift/compare", (req, res) => {
    const b = req.body ?? {};
    if (!validateTechnicalFilePayload(b.baseline) || !validateTechnicalFilePayload(b.candidate)) {
      res.status(400).json({
        error: "Provide valid baseline and candidate TechnicalFile payloads."
      });
      return;
    }
    const baseSnap = extractSnapshotFromTechnicalFile(b.baseline);
    const candSnap = extractSnapshotFromTechnicalFile(b.candidate);
    res.json(compareBatchSnapshots(baseSnap, candSnap));
  });
}

// src/techfile/connectors.ts
import crypto7 from "node:crypto";
var MAX_OTLP_RECORDS = 1e4;
function timingSafeMatch(expected, actual) {
  const a = Buffer.from(expected, "utf-8");
  const b = Buffer.from(actual, "utf-8");
  if (a.length !== b.length) return false;
  return crypto7.timingSafeEqual(a, b);
}
function verifyWebhookRequestAuth(options) {
  const secret = (options.configuredSecret ?? process.env.TECHFILE_WEBHOOK_SECRET ?? "").trim();
  if (!secret) {
    return {
      authorized: false,
      configured: false,
      status: 503,
      error: "Webhook ingestion is disabled until TECHFILE_WEBHOOK_SECRET is configured in the server environment."
    };
  }
  const sigHeader = (options.signatureHeader ?? "").trim();
  if (sigHeader.startsWith("sha256=")) {
    const expected = `sha256=${crypto7.createHmac("sha256", secret).update(options.rawBody, "utf-8").digest("hex")}`;
    if (timingSafeMatch(expected, sigHeader)) {
      return { authorized: true, configured: true, status: 200, method: "hmac_sha256" };
    }
    return {
      authorized: false,
      configured: true,
      status: 401,
      error: "Invalid webhook HMAC signature."
    };
  }
  const authHeader = (options.authorizationHeader ?? "").trim();
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    const provided = authHeader.slice(7).trim();
    if (provided && timingSafeMatch(secret, provided)) {
      return { authorized: true, configured: true, status: 200, method: "bearer" };
    }
  }
  return {
    authorized: false,
    configured: true,
    status: 401,
    error: "Unauthorized webhook request. Provide Authorization Bearer token or X-Techfile-Signature."
  };
}
function unixNanoToIso(raw) {
  if (raw === void 0 || raw === null) return void 0;
  try {
    const big = BigInt(String(raw));
    if (big <= 0n) return void 0;
    const ms = Number(big / 1000000n);
    if (!Number.isFinite(ms) || ms <= 0) return void 0;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? void 0 : d.toISOString();
  } catch {
    return void 0;
  }
}
function extractOtlpAnyValue(val) {
  if (!val || typeof val !== "object" || Array.isArray(val)) return val;
  const v = val;
  if (typeof v.stringValue === "string") return v.stringValue;
  if (typeof v.boolValue === "boolean") return v.boolValue;
  if (v.intValue !== void 0) {
    const n = Number(v.intValue);
    return Number.isFinite(n) ? n : String(v.intValue);
  }
  if (v.doubleValue !== void 0) {
    const n = Number(v.doubleValue);
    return Number.isFinite(n) ? n : String(v.doubleValue);
  }
  if (v.arrayValue && typeof v.arrayValue === "object") {
    const vals = v.arrayValue.values;
    if (Array.isArray(vals)) return vals.map(extractOtlpAnyValue);
  }
  return v;
}
function extractOtlpAttributes(rawAttrs) {
  const out = {};
  if (!Array.isArray(rawAttrs)) return out;
  for (const attr of rawAttrs) {
    if (!attr || typeof attr !== "object") continue;
    const a = attr;
    if (typeof a.key !== "string" || !a.key) continue;
    out[a.key] = extractOtlpAnyValue(a.value);
  }
  return out;
}
function mapOtlpSeverity(sevText, sevNum) {
  const t = typeof sevText === "string" ? sevText.toLowerCase() : "";
  if (t.includes("fatal") || t.includes("crit")) return "critical";
  if (t.includes("err")) return "error";
  if (t.includes("warn")) return "warning";
  if (t.includes("info")) return "info";
  const n = Number(sevNum);
  if (Number.isFinite(n)) {
    if (n >= 21) return "critical";
    if (n >= 17) return "error";
    if (n >= 13) return "warning";
    return "info";
  }
  return "info";
}
function parseOtlpJsonToEvents(payload, options = {}) {
  const records = [];
  let truncated = false;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("OTLP/JSON payload must be an object containing resourceLogs or resourceSpans.");
  }
  const root = payload;
  const pushRecord = (obj) => {
    if (records.length >= MAX_OTLP_RECORDS) {
      truncated = true;
      return;
    }
    records.push(obj);
  };
  if (Array.isArray(root.resourceLogs)) {
    for (const rl of root.resourceLogs) {
      if (!rl || typeof rl !== "object") continue;
      const rlObj = rl;
      const resAttrs = extractOtlpAttributes(rlObj.resource?.attributes);
      const scopeLogs = Array.isArray(rlObj.scopeLogs) ? rlObj.scopeLogs : [];
      for (const sl of scopeLogs) {
        if (!sl || typeof sl !== "object") continue;
        const logRecords = Array.isArray(sl.logRecords) ? sl.logRecords : [];
        for (const lr of logRecords) {
          if (!lr || typeof lr !== "object") continue;
          const lrObj = lr;
          const attrs = { ...resAttrs, ...extractOtlpAttributes(lrObj.attributes) };
          const bodyVal = extractOtlpAnyValue(lrObj.body);
          const msg = typeof bodyVal === "string" ? bodyVal : bodyVal !== void 0 ? JSON.stringify(bodyVal) : "OTLP log record";
          const ts = unixNanoToIso(lrObj.timeUnixNano ?? lrObj.observedTimeUnixNano);
          const severity = mapOtlpSeverity(lrObj.severityText, lrObj.severityNumber);
          pushRecord({
            ...ts ? { timestamp: ts } : {},
            severity,
            message: msg,
            category: typeof attrs["ai.event.category"] === "string" ? attrs["ai.event.category"] : severity === "error" || severity === "critical" ? "error" : "inference",
            model_version: attrs["gen_ai.request.model"] ?? attrs["ai.model.version"] ?? attrs["service.version"],
            user_id: attrs["enduser.id"] ?? attrs["user.id"],
            session_id: attrs["session.id"],
            decision: attrs["ai.decision"],
            human_action: attrs["ai.human_action"],
            risk_flag: attrs["ai.risk_flag"],
            latency_ms: attrs["ai.latency_ms"] ?? attrs["duration_ms"],
            confidence: attrs["ai.confidence"],
            source: options.sourceName ?? "otel-otlp",
            trace_id: lrObj.traceId,
            span_id: lrObj.spanId
          });
        }
      }
    }
  }
  if (Array.isArray(root.resourceSpans)) {
    for (const rs of root.resourceSpans) {
      if (!rs || typeof rs !== "object") continue;
      const rsObj = rs;
      const resAttrs = extractOtlpAttributes(rsObj.resource?.attributes);
      const scopeSpans = Array.isArray(rsObj.scopeSpans) ? rsObj.scopeSpans : [];
      for (const ss of scopeSpans) {
        if (!ss || typeof ss !== "object") continue;
        const spans = Array.isArray(ss.spans) ? ss.spans : [];
        for (const sp of spans) {
          if (!sp || typeof sp !== "object") continue;
          const spObj = sp;
          const attrs = { ...resAttrs, ...extractOtlpAttributes(spObj.attributes) };
          const startIso = unixNanoToIso(spObj.startTimeUnixNano);
          let durationMs;
          try {
            if (spObj.startTimeUnixNano && spObj.endTimeUnixNano) {
              const diff = BigInt(String(spObj.endTimeUnixNano)) - BigInt(String(spObj.startTimeUnixNano));
              if (diff >= 0n) durationMs = Math.round(Number(diff) / 1e6);
            }
          } catch {
          }
          const statusObj = spObj.status;
          const isError = statusObj?.code === 2 || String(statusObj?.code ?? "").toUpperCase() === "STATUS_CODE_ERROR";
          pushRecord({
            ...startIso ? { timestamp: startIso } : {},
            severity: isError ? "error" : "info",
            category: typeof attrs["ai.event.category"] === "string" ? attrs["ai.event.category"] : isError ? "error" : "inference",
            message: typeof spObj.name === "string" ? spObj.name : "OTLP span",
            model_version: attrs["gen_ai.request.model"] ?? attrs["ai.model.version"] ?? attrs["service.version"],
            user_id: attrs["enduser.id"] ?? attrs["user.id"],
            session_id: attrs["session.id"],
            latency_ms: durationMs ?? attrs["ai.latency_ms"],
            confidence: attrs["ai.confidence"],
            risk_flag: attrs["ai.risk_flag"],
            human_action: attrs["ai.human_action"],
            source: options.sourceName ?? "otel-otlp-spans",
            trace_id: spObj.traceId,
            span_id: spObj.spanId
          });
        }
      }
    }
  }
  const parser = new TraceParser();
  const res = parser.ingestText(
    JSON.stringify(records),
    options.sourceName ?? "otel-otlp.json",
    {
      redactIdentifiers: options.redactIdentifiers ?? true,
      formatHint: "json"
    }
  );
  return { events: res.events, report: res.report, truncated };
}

// src/routes/enterprise.ts
function registerEnterpriseRoutes(router, ctx) {
  router.post("/ingest-otel", (req, res) => {
    const rawBody = req.rawBody ?? JSON.stringify(req.body ?? {});
    const auth = verifyWebhookRequestAuth({
      rawBody,
      authorizationHeader: req.header("authorization"),
      signatureHeader: req.header("x-techfile-signature")
    });
    if (!auth.authorized) {
      res.status(auth.status).json({ error: auth.error });
      return;
    }
    try {
      const redact = String(req.query.redact ?? "true") !== "false";
      const { events, report, truncated } = parseOtlpJsonToEvents(req.body, {
        sourceName: sanitizeString(req.query.sourceName, "otel-otlp", 80),
        redactIdentifiers: redact
      });
      const bundle = ctx.buildBundle(events, report, {
        systemName: sanitizeString(req.query.systemName, "OTel Connected AI System", 160),
        systemVersion: sanitizeString(req.query.systemVersion, "1.0.0", 48),
        provider: sanitizeString(req.query.provider, "Cloud Dynasty Labs", 160),
        intendedPurpose: sanitizeString(
          req.query.intendedPurpose,
          "Live OpenTelemetry OTLP/JSON webhook ingestion for EU AI Act documentation.",
          1e3
        ),
        redactIdentifiers: redact
      });
      res.json({
        ...bundle,
        connector_meta: { connector: "otel_otlp_json", truncated, auth_method: auth.method }
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : "Failed to parse OTLP/JSON webhook payload."
      });
    }
  });
  router.post("/ingest-siem", (req, res) => {
    const rawBody = req.rawBody ?? JSON.stringify(req.body ?? {});
    const auth = verifyWebhookRequestAuth({
      rawBody,
      authorizationHeader: req.header("authorization"),
      signatureHeader: req.header("x-techfile-signature")
    });
    if (!auth.authorized) {
      res.status(auth.status).json({ error: auth.error });
      return;
    }
    try {
      const payload = req.body;
      const recordsText = Array.isArray(payload) || payload && typeof payload === "object" ? JSON.stringify(
        Array.isArray(payload) ? payload : Array.isArray(payload.events) ? payload.events : [payload]
      ) : "";
      if (!recordsText) {
        res.status(400).json({ error: "SIEM payload must be a JSON object or events array." });
        return;
      }
      const redact = String(req.query.redact ?? "true") !== "false";
      const parser = new TraceParser();
      const { events, report } = parser.ingestText(
        recordsText,
        sanitizeString(req.query.sourceName, "siem-webhook.json", 80),
        { redactIdentifiers: redact, formatHint: "json" }
      );
      const bundle = ctx.buildBundle(events, report, {
        systemName: sanitizeString(req.query.systemName, "SIEM Connected AI System", 160),
        systemVersion: sanitizeString(req.query.systemVersion, "1.0.0", 48),
        provider: sanitizeString(req.query.provider, "Cloud Dynasty Labs", 160),
        intendedPurpose: sanitizeString(
          req.query.intendedPurpose,
          "Live SIEM webhook ingestion for EU AI Act documentation.",
          1e3
        ),
        redactIdentifiers: redact
      });
      res.json({
        ...bundle,
        connector_meta: { connector: "siem_json_webhook", auth_method: auth.method }
      });
    } catch {
      res.status(400).json({ error: "Failed to ingest SIEM webhook payload." });
    }
  });
}

// src/routes/index.ts
function createApiRouter(ctx, apiLimiter) {
  const apiRouter = express.Router();
  apiRouter.use(apiLimiter);
  registerSystemRoutes(apiRouter, ctx);
  registerIngestionRoutes(apiRouter, ctx);
  registerCryptoRoutes(apiRouter, ctx);
  registerExportRoutes(apiRouter, ctx);
  registerGovernanceRoutes(apiRouter);
  registerEnterpriseRoutes(apiRouter, ctx);
  apiRouter.use((_req, res) => {
    res.status(404).json({ error: "API endpoint not found." });
  });
  return apiRouter;
}

// src/apiApp.ts
var APP_VERSION = "2.1.0";
function parseTrustProxySetting() {
  const raw = process.env.TRUST_PROXY;
  if (!raw || raw.trim() === "") return 1;
  if (raw === "true") return true;
  if (raw === "false") return false;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : 1;
}
function createApiApp(options = {}) {
  const app2 = express2();
  app2.disable("x-powered-by");
  app2.set("trust proxy", parseTrustProxySetting());
  const jsonParser = express2.json({
    limit: "12mb",
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString("utf-8");
    }
  });
  app2.use((req, res, next) => {
    if (req.path.endsWith("/ingest-stream")) {
      next();
      return;
    }
    jsonParser(req, res, next);
  });
  const {
    store: rateLimitStore,
    configuredMode: rateLimitConfiguredMode,
    warning: rateLimitWarning
  } = createDefaultRateLimitStore();
  const apiLimiter = createDistributedRateLimiter(
    rateLimitStore,
    options.rateLimitMax ?? 120,
    options.rateLimitWindowMs ?? 6e4
  );
  const ctx = createRouteContext({
    appVersion: APP_VERSION,
    rateLimitStore,
    rateLimitConfiguredMode,
    rateLimitWarning
  });
  const apiRouter = createApiRouter(ctx, apiLimiter);
  app2.use("/api/v1", apiRouter);
  app2.use("/api", apiRouter);
  app2.use(
    (err, _req, res, _next) => {
      const statusObj = err;
      const rawStatus = typeof statusObj?.status === "number" ? statusObj.status : typeof statusObj?.statusCode === "number" ? statusObj.statusCode : 500;
      const status = rawStatus >= 400 && rawStatus < 600 ? rawStatus : 500;
      if (status >= 500) {
        console.error("[TECHFILE API ERROR]", err);
      }
      if (res.headersSent) return;
      if (statusObj?.type === "entity.parse.failed") {
        res.status(400).json({ error: "Invalid JSON request body." });
        return;
      }
      if (statusObj?.type === "entity.too.large" || status === 413) {
        res.status(413).json({ error: "Request payload exceeds maximum allowed size." });
        return;
      }
      res.status(status).json({ error: status >= 500 ? "Internal API error." : "Invalid request." });
    }
  );
  return app2;
}

// src/vercelEntry.ts
var app = createApiApp();
var vercelEntry_default = app;
export {
  vercelEntry_default as default
};
