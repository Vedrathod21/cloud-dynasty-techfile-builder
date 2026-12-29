/**
 * OpenAPI 3.1.0 specification generator and zero-CDN HTML API reference builder
 * for TECHFILE BUILDER REST API (/api/v1/*).
 */

export function buildOpenApiSpec() {
  return {
    openapi: "3.1.0",
    info: {
      title: "Cloud Dynasty TECHFILE BUILDER API",
      version: "2.1.0",
      description:
        "Convert runtime AI telemetry traces into EU AI Act (Articles 9–15 & Annex IV) evidence packets, SHA-256 hash chains, optional detached Ed25519 signatures, risk registers, and multi-format audit reports. Outputs are compliance-support artifacts, not legal certification.",
      contact: {
        name: "Cloud Dynasty",
      },
    },
    servers: [
      { url: "/api/v1", description: "Versioned v1 API" },
      { url: "/api", description: "Backward-compatible alias" },
    ],
    tags: [
      { name: "System", description: "Health, sample traces, frameworks, and API docs" },
      { name: "Ingestion", description: "Buffered, streamed, and ZIP trace ingestion" },
      { name: "Cryptography", description: "SHA-256 hash-chain verification and Ed25519 signing" },
      { name: "Exports", description: "Audit report generation in PDF, DOCX, MD, JSON, and CSV" },
      { name: "Governance", description: "Custom regulatory rule packs, version diffing, and drift comparison" },
      { name: "Enterprise", description: "KMS status, OTel/SIEM webhooks, and async export job queue" },
    ],
    components: {
      schemas: {
        ErrorResponse: {
          type: "object",
          required: ["error"],
          properties: {
            error: { type: "string" },
          },
        },
        SigningKeyInfo: {
          type: "object",
          required: ["algorithm", "key_id", "key_source"],
          properties: {
            algorithm: { type: "string", enum: ["ed25519"] },
            key_id: { type: "string" },
            key_source: { type: "string", enum: ["env_configured", "ephemeral_session"] },
            public_key_pem: { type: "string" },
            fingerprint_sha256: { type: "string" },
          },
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
            "authenticity_notice",
          ],
          properties: {
            algorithm: {
              type: "string",
              enum: [
                "ed25519",
                "ecdsa-p256-sha256",
                "ecdsa-p384-sha384",
                "rsa-pss-sha256",
                "rsa-pkcs1-sha256",
              ],
            },
            key_id: { type: "string" },
            key_source: {
              type: "string",
              enum: ["external_kms", "env_configured", "ephemeral_session"],
            },
            kms_provider: { type: "string" },
            kms_algorithm: { type: "string" },
            signed_at: { type: "string", format: "date-time" },
            packet_id: { type: "string" },
            manifest_root_hash: { type: "string" },
            payload_digest_sha256: { type: "string" },
            signature_base64: { type: "string" },
            public_key_pem: { type: "string" },
            authenticity_notice: { type: "string" },
          },
        },
        ThresholdsInput: {
          type: "object",
          properties: {
            maxErrorRate: { type: "number", minimum: 0, maximum: 100 },
            maxLatencyMs: { type: "number", minimum: 1, maximum: 600000 },
            minConfidence: { type: "number", minimum: 0, maximum: 1 },
            maxRiskFlags: { type: "number", minimum: 0, maximum: 10000 },
          },
        },
      },
      responses: {
        RateLimited: {
          description: "Too many requests from this client IP",
          content: {
            "application/json": { schema: { $ref: "#/components/schemas/ErrorResponse" } },
          },
        },
      },
    },
    paths: {
      "/health": {
        get: {
          tags: ["System"],
          summary: "Health check and active signing key info",
          responses: {
            "200": { description: "Service healthy with active Ed25519 key metadata" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/sample": {
        get: {
          tags: ["System"],
          summary: "Load bundled sample JSONL traces and default system metadata",
          responses: {
            "200": { description: "Sample trace bundle" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/frameworks": {
        get: {
          tags: ["System"],
          summary: "List supported regulatory traceability frameworks",
          responses: {
            "200": { description: "Framework metadata list (ISO 42001, ISO 23894, NIST AI RMF, GDPR)" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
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
                    thresholds: { $ref: "#/components/schemas/ThresholdsInput" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Generated technical file, mappings, risks, analytics, and markdown" },
            "400": { description: "Invalid input payload" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/ingest-stream": {
        post: {
          tags: ["Ingestion"],
          summary: "Stream large NDJSON/JSONL or CSV trace logs line-by-line (max 50 MB / 50k records)",
          parameters: [
            {
              name: "format",
              in: "query",
              schema: { type: "string", enum: ["jsonl", "csv"], default: "jsonl" },
            },
            {
              name: "redact",
              in: "query",
              schema: { type: "boolean", default: true },
            },
            { name: "sourceName", in: "query", schema: { type: "string" } },
            { name: "systemName", in: "query", schema: { type: "string" } },
            { name: "systemVersion", in: "query", schema: { type: "string" } },
            { name: "provider", in: "query", schema: { type: "string" } },
            { name: "intendedPurpose", in: "query", schema: { type: "string" } },
          ],
          requestBody: {
            required: true,
            content: {
              "application/x-ndjson": { schema: { type: "string" } },
              "text/csv": { schema: { type: "string" } },
              "text/plain": { schema: { type: "string" } },
            },
          },
          responses: {
            "200": { description: "Stream-ingested technical file bundle and stream_meta" },
            "400": { description: "Stream parse or limit error" },
            "413": { description: "Stream exceeded maximum byte cap" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/ingest-zip": {
        post: {
          tags: ["Ingestion"],
          summary: "Safely extract and ingest bounded base64 ZIP archives",
          responses: {
            "200": { description: "Generated technical file bundle" },
            "400": { description: "Invalid or unsafe ZIP archive" },
            "413": { description: "Archive exceeded upload size limit" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/verify": {
        post: {
          tags: ["Cryptography"],
          summary: "Verify SHA-256 item digests, hash chain links, and manifest root hash",
          responses: {
            "200": { description: "Integrity verification report" },
            "400": { description: "Invalid evidence packet" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/signing/public-key": {
        get: {
          tags: ["Cryptography"],
          summary: "Export the active Ed25519 public key PEM and SHA-256 fingerprint",
          responses: {
            "200": {
              description: "Active public key metadata",
              content: {
                "application/json": { schema: { $ref: "#/components/schemas/SigningKeyInfo" } },
              },
            },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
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
                  schema: { $ref: "#/components/schemas/DetachedSignatureEnvelope" },
                },
              },
            },
            "400": { description: "Missing or invalid evidence packet" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/verify-signature": {
        post: {
          tags: ["Cryptography"],
          summary:
            "Verify a detached Ed25519, ECDSA, or RSA signature envelope against an evidence packet",
          responses: {
            "200": { description: "Signature verification result" },
            "400": { description: "Missing packet or signature envelope" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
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
                enum: ["pdf", "pdfa", "risk-pdf", "audit-pdf", "docx", "md", "json", "csv", "risks-csv", "gaps-csv"],
              },
            },
          ],
          responses: {
            "200": { description: "Exported document or CSV attachment" },
            "400": { description: "Invalid format or payload" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/rule-packs/validate": {
        post: {
          tags: ["Governance"],
          summary: "Validate a custom regulatory rule pack JSON schema (ReDoS-safe keyword/category matchers)",
          responses: {
            "200": { description: "Validated rule pack metadata" },
            "400": { description: "Schema validation error" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/rule-packs/diff": {
        post: {
          tags: ["Governance"],
          summary: "Diff two custom regulatory rule pack versions (added, removed, modified rules)",
          responses: {
            "200": { description: "Rule pack diff report" },
            "400": { description: "Invalid base or next rule pack" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/drift/compare": {
        post: {
          tags: ["Governance"],
          summary: "Compare two technical file snapshots for historical drift across errors, risks, gaps, and models",
          responses: {
            "200": { description: "Cross-batch drift comparison report" },
            "400": { description: "Invalid baseline or candidate payload" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/enterprise/status": {
        get: {
          tags: ["Enterprise"],
          summary: "Inspect active signing provider, rate-limiter mode, webhook readiness, and job queue stats (zero secrets)",
          responses: { "200": { description: "Enterprise infrastructure adapter status" } },
        },
      },
      "/ingest-otel": {
        post: {
          tags: ["Enterprise"],
          summary: "Authenticated OpenTelemetry OTLP/JSON log & span webhook ingestion (requires TECHFILE_WEBHOOK_SECRET)",
          responses: {
            "200": { description: "Normalized trace bundle" },
            "401": { description: "Invalid Bearer token or HMAC-SHA256 signature" },
            "503": { description: "TECHFILE_WEBHOOK_SECRET not configured" },
          },
        },
      },
      "/ingest-siem": {
        post: {
          tags: ["Enterprise"],
          summary: "Authenticated SIEM JSON webhook ingestion (requires TECHFILE_WEBHOOK_SECRET)",
          responses: {
            "200": { description: "Normalized trace bundle" },
            "401": { description: "Invalid Bearer token or HMAC-SHA256 signature" },
            "503": { description: "TECHFILE_WEBHOOK_SECRET not configured" },
          },
        },
      },
      "/jobs/export/{format}": {
        post: {
          tags: ["Enterprise"],
          summary: "Enqueue a non-blocking background report export job (returns 202 Accepted)",
          responses: {
            "202": { description: "Job accepted with status_url and download_url" },
            "400": { description: "Invalid format or payload" },
          },
        },
      },
      "/jobs/{jobId}": {
        get: {
          tags: ["Enterprise"],
          summary: "Check status of an async background export job",
          responses: {
            "200": { description: "Job status metadata" },
            "404": { description: "Job not found or expired" },
          },
        },
      },
      "/jobs/{jobId}/download": {
        get: {
          tags: ["Enterprise"],
          summary: "Download completed artifact from an async background export job",
          responses: {
            "200": { description: "Generated report binary/text attachment" },
            "409": { description: "Job not completed yet" },
            "404": { description: "Job not found or expired" },
          },
        },
      },
      "/openapi.json": {
        get: {
          tags: ["System"],
          summary: "Retrieve this OpenAPI 3.1.0 JSON specification",
          responses: { "200": { description: "OpenAPI 3.1 JSON document" } },
        },
      },
      "/docs": {
        get: {
          tags: ["System"],
          summary: "View self-hosted zero-CDN HTML API reference documentation",
          responses: { "200": { description: "HTML API documentation page" } },
        },
      },
    },
  };
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function buildApiDocsHtml(): string {
  const spec = buildOpenApiSpec();
  const rows: string[] = [];

  for (const [routePath, methods] of Object.entries(spec.paths)) {
    for (const [method, rawOp] of Object.entries(methods as Record<string, { tags?: string[]; summary?: string; responses?: Record<string, { description?: string }> }>)) {
      const tag = escapeHtml(rawOp.tags?.[0] ?? "API");
      const summary = escapeHtml(rawOp.summary ?? "");
      const statusList = Object.keys(rawOp.responses ?? {})
        .map((code) => `<code>${escapeHtml(code)}</code>`)
        .join(" ");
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
  <title>${escapeHtml(spec.info.title)} — Reference</title>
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
    <div class="meta">Cloud Dynasty · OpenAPI ${escapeHtml(spec.openapi)} · v${escapeHtml(spec.info.version)}</div>
    <h1>${escapeHtml(spec.info.title)}</h1>
    <p class="desc">${escapeHtml(spec.info.description)}</p>
    <div class="links">
      <a href="/api/v1/openapi.json">OpenAPI 3.1 JSON</a>
      <a href="/api/v1/signing/public-key">Active Ed25519 Public Key</a>
      <a href="/api/v1/health">Health Status</a>
      <a href="/">← Back to Workspace</a>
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
