# Changelog

All notable changes to **Cloud Dynasty TECHFILE BUILDER** are documented in this file.

## [2.1.0] — 2026-12-29

### Phase I — Native Cloud KMS & Strict ISO 19005-2 PDF/A-2b
- **Native Google Cloud KMS & AWS KMS Signing (`src/techfile/kms.ts`):** Added first-class Google Cloud KMS (`TECHFILE_GCP_KMS_KEY_VERSION`, OAuth2 token or RS256 Service Account JWT exchange, `publicKey` + `:asymmetricSign`) and AWS KMS (`TECHFILE_AWS_KMS_KEY_ID`, `AWS_REGION`, pure-Node AWS SigV4 request signing, `TrentService.GetPublicKey` + `TrentService.Sign`) alongside external HTTPS webhooks and local Ed25519. Unified canonical manifest payload construction via `buildSignablePayload()` and wired CLI `--sign` through `signEvidenceManifestWithProvider()`.
- **Multi-Algorithm Signature Verification (`src/techfile/signing.ts`):** Upgraded `verifyEvidenceManifestSignature()` and OpenAPI schemas to verify `ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha256`, and `rsa-pkcs1-sha256` envelopes with algorithm/provider attribution in `OverviewView`.
- **Strict ISO 19005-2 PDF/A-2b (`src/techfile/reports/pdfa.ts`, `helpers.ts`):** Switched `buildPdfABuffer()` to PDFKit's native `subset: "PDF/A-2b"` embedding the `sRGB IEC61966-2.1` ICC `OutputIntent` (`GTS_PDFA1`), uncompressed XMP `pdfaid:part=2`/`conformance=B`, trailer `/ID`, opaque color fills, and 100% embedded subsetted TrueType fonts (zero unembedded Standard 14 Helvetica fonts), paired with `inspectPdfACompliance()`.
- **Tests:** Added `tests/phasei.test.ts` validating real RS256 OAuth2 + ECDSA P-256 GCP KMS verification, AWS SigV4 + RSA-PSS AWS KMS verification, fail-closed `503` `/api/v1/sign` behavior, and all 10 ISO 19005-2 PDF/A-2b structural invariants.

### Phase H2 — Code Hygiene & CI Readiness
- **Modular Express 5 Route Decomposition (`src/routes/*`):** Split `server.ts` into domain route modules (`system.ts`, `ingestion.ts`, `crypto.ts`, `exports.ts`, `governance.ts`, `enterprise.ts`), shared `RouteContext` (`context.ts`), and router composer (`index.ts`), reducing `server.ts` to 115 lines while keeping `createApp()` and `/api/v1/*` + `/api/*` aliases unchanged and unifying sync/async export rendering.
- **Frontend Hook Extraction (`client/src/hooks/useTracePipeline.ts`):** Extracted trace pipeline, file/ZIP/stream ingestion, sample bootstrapping, risk/section mutations, and oversight decision state out of `client/src/App.tsx` (reducing `App.tsx` from 988 to ~450 lines).
- **Compiled Server Bundle & CI Workflow:** Added `npm run build:server` (`esbuild` ESM bundle at `dist-server/server.mjs`), `npm run start:dist`, `npm run audit` (`bun audit`), `npm run verify:ci`, `.gitignore`, and `.github/workflows/ci.yml`.
- **Tests:** Added `tests/phaseh2.test.ts` verifying modular router parity across `/api/v1` and `/api` and clean execution of the compiled `dist-server/server.mjs` bundle.

### Phase H — Enterprise Ecosystem Adapters & Archival Exports
- **Pluggable KMS / HSM Webhook Signing Provider (`src/techfile/kms.ts`):** Added `signEvidenceManifestWithProvider()` and `getActiveSigningProviderStatus()` with strict HTTPS & non-private-host URL validation and digest-only HMAC-authenticated requests when `TECHFILE_KMS_SIGN_URL` is configured (fails closed on unreachable endpoint; falls back to env-configured or labeled ephemeral Ed25519 key when unset).
- **Distributed Rate Limiter (`src/techfile/rateLimiter.ts`):** Replaced single-process-only limiter with `RateLimitStore` supporting both default `MemoryRateLimitStore` and Upstash/Redis REST-compatible `RedisRestRateLimitStore` (`REDIS_REST_URL`, `REDIS_REST_TOKEN`) with graceful fallback and `X-RateLimit-*` response headers.
- **OpenTelemetry (OTLP/JSON) & SIEM Webhook Connectors (`src/techfile/connectors.ts`):** Added `POST /api/v1/ingest-otel` and `POST /api/v1/ingest-siem` with strict fail-closed auth (`503` when `TECHFILE_WEBHOOK_SECRET` is unset, `401` on invalid Bearer token or raw-body HMAC-SHA256 `X-Techfile-Signature` compared via `crypto.timingSafeEqual`).
- **Async Background Report Job Queue (`src/techfile/jobQueue.ts`):** Added bounded FIFO queue (concurrency `2`, max `100` jobs, `15 min` TTL) exposed at `POST /api/v1/jobs/export/:format` (`202 Accepted`), `GET /api/v1/jobs/:jobId`, and `GET /api/v1/jobs/:jobId/download`.
- **Archival PDF/A-2b Profile (`src/techfile/reports/pdfa.ts`):** Added `pdfa` export format embedding an XMP `pdfaid:part=2` / `pdfaid:conformance=B` metadata stream across Web UI, `/api/v1/export/pdfa`, async jobs, OpenAPI 3.1, and CLI (`--format pdfa`). Clearly notes that formal ISO 19005-2 certification requires external veraPDF validation with ICC profiles.
- **Enterprise Status Endpoint:** Added `GET /api/v1/enterprise/status` exposing active adapter modes and queue counts with zero secrets.
- **Tests:** Added `tests/phaseh.test.ts` covering URL guards, KMS webhook signing, Redis REST rate limiting, OTLP/JSON parsing & webhook auth, PDF/A-2b XMP export, and async export jobs.

### Phase F3 — Modularization & Governance Extensibility
- **Modular Report Engine & Standalone PDF Presets:** Split `src/techfile/report.ts` into cohesive format modules under `src/techfile/reports/` (`helpers.ts`, `csv.ts`, `json.ts`, `markdown.ts`, `docx.ts`, `pdf.ts`, `presets.ts`) while keeping `ReportBuilder` backward-compatible. Added standalone **`risk-pdf`** (Article 9 Risk Assessment PDF with 5×5 matrix) and **`audit-pdf`** (Article 12/14 Audit Trail PDF with SHA-256 hash chain & oversight log) exports across Web UI, `/api/v1/export/:format`, OpenAPI 3.1, and CLI.
- **Custom Regulatory Rule Packs & Version Diffing:** Added pure-TS `src/techfile/rulePacks.ts` (strict schema validation, ReDoS-safe keyword/category matching, and rule-version diffing), `POST /api/v1/rule-packs/validate`, `POST /api/v1/rule-packs/diff`, CLI `diff-rules`, and `CustomRulePackPanel` in `PipelineView`.
- **Cross-Batch Historical Drift Comparison:** Added pure-TS `src/techfile/drift.ts` comparing technical file snapshots across errors, risk flags, coverage, gaps, latency, confidence, and model versions, exposed via `POST /api/v1/drift/compare`, CLI `compare`, and `DriftComparisonPanel` in `RiskAnalyticsView`.
- **Frontend Hook Extraction:** Extracted `client/src/hooks/useExportActions.ts` and `client/src/hooks/useLocalWorkspaces.ts` out of `client/src/App.tsx`.
- **Tests:** Added `tests/phasef3.test.ts` covering modular PDF presets, custom rule pack validation/eval/diff, drift regression alerts, new API routes, OpenAPI schema updates, and CLI subcommands.

### Phase F2 — Integrity & Local Reliability Hardening
- **Strict Integrity Verification Mode:** Updated `verifyEvidencePacket()` (`src/techfile/integrity.ts`), `POST /api/v1/verify`, and CLI `verify` to reject missing/stripped `hash_chain` or `manifest_root_hash` by default (explicit opt-in via `allowLegacyWithoutChain: true` or CLI `--allow-legacy`), returning clear `warnings[]` surfaced in `OverviewView`.
- **Crypto Endpoint Validation & Caps:** Added `validateEvidencePacketPayload()` (`src/techfile/validation.ts`) enforcing structure, `MAX_EVIDENCE_ITEMS = 1000`, and `MAX_EVIDENCE_PACKET_BYTES = 8 MB` across `/api/v1/verify`, `/api/v1/sign`, and `/api/v1/verify-signature` (`400`/`413`).
- **Workspace Quota Handling & JSON Backup/Restore:** Updated `client/src/workspaceStore.ts` to report `QuotaExceededError` visibly instead of swallowing it silently, and added **Export JSON / Import JSON** backup controls in `OverviewView` with schema validation and clamping.
- **Modularization & 50k-Row Benchmark:** Extracted browser-safe `client/src/markdownPreview.ts` out of `App.tsx` and added `tests/phasef2.test.ts` including a **50,000-row NDJSON streaming ingestion benchmark** and cap test.

### Phase F & Local Multi-System Workspace
- **Local Multi-System Workspace (Offline):** Added `client/src/workspaceStore.ts` and sidebar Save / New / Select / Delete controls in `OverviewView` to manage multiple AI systems, saved technical files, risk registers, oversight logs, and detached signatures in browser `localStorage` without cloud accounts.
- **Detached Ed25519 Signatures & Key Export:** Added `src/techfile/signing.ts` (`GET /api/v1/signing/public-key`, `POST /api/v1/sign`, `POST /api/v1/verify-signature`) using Node.js `node:crypto`, SHA-256 key fingerprints, envelope size guards, and UI downloads for `.json` signature envelopes and `.pem` public keys. Reads `TECHFILE_SIGNING_PRIVATE_KEY_PEM` when configured or generates an explicitly labeled `ephemeral_session` key pair (zero hardcoded secrets).
- **Versioned API, OpenAPI 3.1 & Self-Hosted Docs:** Mounted shared router at `/api/v1/*` alongside backward-compatible `/api/*` aliases, exposed `GET /api/v1/openapi.json` with reusable component schemas (`src/techfile/openapi.ts`), and added a zero-CDN HTML reference page at `GET /api/v1/docs`.
- **Streaming Ingestion:** Added `src/techfile/streaming.ts` and `POST /api/v1/ingest-stream` (bypassed from `express.json()`) to stream large NDJSON/JSONL and CSV logs line-by-line with 50 MB / 50,000-record safety limits.
- **Node.js CLI Parity:** Expanded `src/techfile/cli.ts` (`npm run cli`) with `generate` (default, `--stream`, `--sign`), `verify` (hash chain + detached Ed25519 verification), `keygen` (`0600` Ed25519 PEM pair generator), and `openapi` subcommands.
- **Oversight Approve / Reject / Escalate Workflow:** Added formal reviewer ID attribution, decision buttons, and timestamped audit history in `EvidenceView`; merged decisions automatically into exported reports via `formatOversightNotesForExport`.
- **Roadmap:** Added `FUTUREROADMAP.md` documenting optional hosted **Cloud SQL (PostgreSQL)** persistence, accounts & RBAC (Firebase setup was declined and omitted).
- **Tests:** Added `tests/phasef.test.ts` covering Ed25519 signing/tamper detection, streaming ingestion bounds, Node CLI artifacts, and `/api/v1/*` OpenAPI & streaming endpoints.

## [2.0.0] — 2026-12-28

### Phase E1 — Hardening & Documentation Sync
- **Express 5 Production Fix:** Replaced `app.get("*", ...)` wildcard fallback with Express 5-safe `app.use(...)` SPA fallback and added a JSON `404` handler for unknown `/api/*` paths.
- **Testable Server Factory:** Exported `createApp()` from `server.ts` so HTTP integration tests mount the live Express app without binding port `3000`.
- **Proxy & Payload Hardening:** Added configurable `TRUST_PROXY` support, numeric bounds clamping for analytics thresholds, and strict nested validators (`validateRisksPayload`, `validateOversightNotesPayload`) capping counts and field lengths on `POST /api/export/:format`.
- **Risk & Monitoring Controls:** Added human-verified **residual risk (`P × I`)** controls (with clear/unset option and change history) and **configurable analytics alert thresholds** in `RiskAnalyticsView`.
- **Docs & Sync:** Synced `package.json` version to `2.0.0`, rewrote `README.md` for Node.js/TypeScript, and added `.env.example` and `CHANGELOG.md`.
- **Integration Tests:** Added `tests/api.test.ts` verifying `/api/health`, `/api/frameworks`, `/api/generate`, custom thresholds, `/api/export/*` validation & formula neutralization, rate limiting (`429`), and Express 5 production fallback initialization.

### Phase D — Report Generation 2.0 & UI Polish
- Upgraded `ReportBuilder` with PDF cover page, dynamic TOC, running headers, `Page X of Y` footers (zero stray blank pages), Word headers/footers & styled runs, Markdown 2.0 TOC/appendices, and 3 RFC-4180 CSV exports (`csv`, `risks-csv`, `gaps-csv`) with spreadsheet formula neutralization.
- Added all 7 export formats to the **Export Packet** dropdown forwarding live `risks` and `oversightNotes`.
- Added client-side Event Log pagination (`10 / 25 / 50` rows per page).
- Added persisted Light/Dark theme toggle in the footer backed by semantic Tailwind v4 CSS variables.

### Phases A–C — Core Migration, Governance, Risk & Analytics
- Migrated imported Python prototype to Node.js 22 / TypeScript (`Express 5 + React 19 + Vite 8 + Tailwind CSS v4`).
- Fixed nested-key SHA-256 canonical serialization bug, >20-event aggregation truncation bug, silent timestamp fabrication, unsanitized `Content-Disposition` headers, and static completeness scores.
- Added multi-format ingestion (`json`, `jsonl`, `csv`, `yaml`, `xml`, bounded `zip`), contradiction detection, explicit provenance states, and cross-framework traceability (`ISO/IEC 42001`, `ISO/IEC 23894`, `NIST AI RMF`, `GDPR`).
- Added auto-seeded 5×5 risk register (residual risk left `null` until human entry) and factual monitoring analytics (`p95`, hourly UTC timeline, model version comparison, threshold alerts).

## [1.0.0] — Initial Import
- Original Python prototype supporting JSONL parsing, basic AI Act mapping, SHA-256 hashing, and MD/JSON/DOCX/PDF export.
