# TECHFILE BUILDER

**CLOUD DYNASTY** · *Beyond Boundaries. Beyond Time.*

> Runtime Traces → Audit-Ready EU AI Act Technical Files & Evidence Packets

## What It Does

Engineering teams already emit logs, telemetry, and runtime traces. Compliance and legal reviewers need structured, reviewer-ready evidence packets aligned with the **EU AI Act** (Articles 9–15 and Annex IV).

**TECHFILE BUILDER (v2.1.0)** bridges that gap:

1. **Ingest** JSON, JSONL, CSV, YAML, XML, free-form logs, bounded ZIP archives, or **streamed** large NDJSON/CSV logs (up to 50 MB / 50k records) with strict timestamp validation, duplicate detection, and data quality scoring.
2. **Map** runtime events to EU AI Act Articles 9–15, Annex IV sections (S1–S9), and cross-framework traceability modules (**ISO/IEC 42001**, **ISO/IEC 23894**, **NIST AI RMF**, **GDPR**) — explicitly distinguishing `detected`, `inferred`, `manual`, `missing`, and `requires_verification` states.
3. **Verify Integrity & Sign** using deep canonical JSON serialization, full 64-character SHA-256 digests, a tamper-evident hash chain, a technical-file manifest root hash, and optional **detached digital signatures** via **native Google Cloud KMS**, **native AWS KMS (SigV4)**, external HTTPS KMS webhooks, or local Ed25519 keys (`Ed25519`, `ECDSA P-256/P-384`, `RSA-PSS/PKCS1`).
4. **Manage Systems, Risks & Oversight** with an **offline local multi-system workspace** (`localStorage`), formal oversight **approve / reject / escalate** workflows with operator attribution and audit history, an evidence-seeded 5×5 risk register (residual risk remains `unset` until entered by a human reviewer), model version comparison, hourly UTC timelines, and configurable alert thresholds.
5. **Export Reports & Run Headlessly (10 Formats)** with Cloud Dynasty branding via web UI, REST API (`/api/v1/*` + OpenAPI 3.1), async job queue, or the **Node.js CLI**: **PDF** (cover page, dynamic TOC, `Page X of Y`), **Strict ISO 19005-2 PDF/A-2b** (embedded sRGB ICC OutputIntent + subsetted TrueType fonts + XMP), **Risk Assessment PDF**, **Audit Trail PDF**, **DOCX** (editable with headers/footers), **Markdown**, **JSON**, and formula-safe **CSV** exports (`evidence`, `risks`, and `compliance gaps`).

> **Disclaimer:** This software generates an audit-oriented documentation starting point from runtime traces. It does **not** constitute legal advice, a formal conformity assessment, or a signed EU Declaration of Conformity. SHA-256 digests verify content *integrity*, not legal *authenticity* without an external digital signature / PKI certificate.

---

## Tech Stack

- **Runtime:** Node.js 22+ / TypeScript (`tsx`)
- **Backend:** Express 5 (`server.ts`)
- **Frontend:** React 19, Vite 8, Tailwind CSS v4 (Light & Dark themes)
- **Exports:** `pdfkit` (PDF), `docx` (OOXML), RFC-4180 CSV with spreadsheet formula neutralization
- **Parsing:** `yaml`, `jszip` (bounded, zip-slip / zip-bomb guarded), entity-safe XML parser

*(Note: This workspace migrated the original Python prototype to Node.js/TypeScript. Legacy sample output files in `output/` are retained for reference.)*

---

## Quick Start

```bash
# Install dependencies
npm install

# Run development server (http://localhost:3000)
npm run dev

# Type-check & run tests
npm run lint
npm test

# Run the Node.js CLI (CI/CD headless generation, verification, keygen & OpenAPI)
npm run cli -- -i samples/sample_traces.jsonl -o output --format md,json,pdf,risk-pdf,audit-pdf,docx,csv,risks-csv,gaps-csv --sign
npm run cli -- verify output/<file_id>_technical_file.json output/<file_id>_signature.json
npm run cli -- diff-rules rules_v1.json rules_v2.json
npm run cli -- compare baseline_technical_file.json candidate_technical_file.json
npm run cli -- keygen -o keys
npm run cli -- openapi -o openapi.json

# Production build & start
npm run build
npm run build:server
NODE_ENV=production npm start
# Or run compiled ESM server bundle directly:
# NODE_ENV=production npm run start:dist

# Full CI verification (type-check, tests, Vite build, server bundle, bun audit)
npm run verify:ci
```

Optional environment variables are documented in `.env.example` (`PORT`, `NODE_ENV`, `TRUST_PROXY`, `TECHFILE_SIGNING_PRIVATE_KEY_PEM`, `TECHFILE_SIGNING_PUBLIC_KEY_PEM`, `TECHFILE_SIGNING_KEY_ID`).

---

## Project Layout

```text
.
├── server.ts                         # Express 5 bootstrap, middleware & createApp() factory
├── src/routes/                       # Modular Express 5 domain routers (/api/v1/* & /api/*)
│   ├── index.ts                      # Router composer & API 404 fallback
│   ├── context.ts                    # Shared RouteContext, bundle builder & export renderer
│   ├── system.ts                     # /health, /enterprise/status, /openapi.json, /docs, /sample, /frameworks
│   ├── ingestion.ts                  # /generate, /ingest-stream, /ingest-zip
│   ├── crypto.ts                     # /signing/public-key, /verify, /sign, /verify-signature
│   ├── exports.ts                    # /export/:format, /jobs/export/:format, /jobs/:jobId*
│   ├── governance.ts                 # /rule-packs/validate, /rule-packs/diff, /drift/compare
│   └── enterprise.ts                 # /ingest-otel, /ingest-siem
├── src/techfile/
│   ├── models.ts                     # Shared TypeScript interfaces & enums
│   ├── parser.ts                     # Multi-format ingestion & quality scoring
│   ├── mapper.ts                     # EU AI Act rule engine v2.0.0 & contradictions
│   ├── generator.ts                  # Evidence packet & Annex IV S1–S9 builder
│   ├── integrity.ts                  # Canonical JSON, SHA-256 chain & verifier
│   ├── signing.ts                    # Detached Ed25519 signing & verification
│   ├── streaming.ts                  # Streaming NDJSON/CSV ingestion (50 MB / 50k cap)
│   ├── openapi.ts                    # OpenAPI 3.1.0 specification generator
│   ├── cli.ts                        # Headless Node.js CLI (--stream, --sign)
│   ├── risk.ts                       # Evidence-seeded 5×5 risk register
│   ├── analytics.ts                  # Telemetry stats, p95, model comparison & alerts
│   ├── report.ts                     # Facade delegating to src/techfile/reports/*
│   ├── reports/                      # Modular PDF, PDF/A-2b, risk-pdf, audit-pdf, DOCX, MD, JSON, CSV
│   ├── kms.ts                        # Pluggable KMS/HSM webhook signing provider & URL guards
│   ├── rateLimiter.ts                # Memory & Redis REST distributed rate limiter
│   ├── connectors.ts                 # OTLP/JSON & SIEM webhook parsers + HMAC/Bearer auth
│   ├── jobQueue.ts                   # Bounded async export job queue
│   ├── rulePacks.ts                  # Custom regulatory rule pack validation, eval & diff
│   ├── drift.ts                      # Cross-batch historical drift comparison engine
│   ├── validation.ts                 # Payload caps, sanitization & rate limiter
│   └── frameworks/                   # ISO 42001, ISO 23894, NIST AI RMF, GDPR
├── client/src/
│   ├── App.tsx                       # 3-zone topbar shell, 10-format export, theme toggle
│   ├── hooks/                        # useTracePipeline, useExportActions & useLocalWorkspaces
│   ├── workspaceStore.ts             # Offline local multi-system workspace store
│   ├── index.css                     # Semantic Light/Dark Cloud Dynasty design tokens
│   ├── presets.ts                    # Sample trace scenarios
│   └── components/
│       ├── OverviewView.tsx          # KPIs, Ed25519 sign/verify, local workspaces
│       ├── PipelineView.tsx          # Trace upload, ZIP import, policy rules, quality report
│       ├── CustomRulePackPanel.tsx   # Custom JSON rule pack import, hits & version diff
│       ├── EvidenceView.tsx          # Packet, approve/reject/escalate oversight, paginated log
│       ├── RiskAnalyticsView.tsx     # 5×5 matrix, residual risk entry, thresholds, charts
│       ├── DriftComparisonPanel.tsx  # Cross-batch drift deltas against saved workspaces
│       ├── TechnicalFileView.tsx     # Annex IV editor, gap checklist, live Markdown
│       └── EventInspectorModal.tsx   # Event compliance & raw payload drawer
├── .github/workflows/ci.yml          # GitHub Actions CI (lint, test, build, build:server, audit)
├── samples/sample_traces.jsonl       # Sample runtime traces
├── tests/
│   ├── techfile.test.ts              # Core module & Report 2.0 unit tests
│   ├── api.test.ts                   # Express HTTP integration & security tests
│   ├── phasef.test.ts                # Ed25519, streaming, CLI & /api/v1 tests
│   ├── phasef2.test.ts               # Strict integrity, caps, backup & 50k stream benchmark
│   ├── phasef3.test.ts               # PDF presets, rule packs, drift & CLI tests
│   ├── phaseh.test.ts                # KMS webhook, Redis limiter, OTel/SIEM, PDF/A & job queue tests
│   ├── phaseh2.test.ts               # Modular router parity & esbuild server bundle tests
│   └── phasei.test.ts                # Native GCP/AWS Cloud KMS & strict ISO PDF/A-2b tests
├── .env.example
├── FUTUREROADMAP.md
└── CHANGELOG.md
```

---

## HTTP API Endpoints (`/api/v1/*` and backward-compatible `/api/*`)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/health` | Service health, version (`2.1.0`), and active Ed25519 key info |
| `GET` | `/api/v1/docs` | Self-hosted zero-CDN HTML API reference page |
| `GET` | `/api/v1/openapi.json` | Machine-readable OpenAPI 3.1.0 JSON specification |
| `GET` | `/api/v1/sample` | Load bundled `samples/sample_traces.jsonl` and default metadata |
| `GET` | `/api/v1/frameworks` | Metadata for supported governance traceability frameworks |
| `POST` | `/api/v1/generate` | Ingest trace text (`formatHint`, `redactIdentifiers`, `thresholds`) and build bundle |
| `POST` | `/api/v1/ingest-stream` | Stream raw NDJSON/JSONL or CSV trace logs line-by-line (max 50 MB / 50k records) |
| `POST` | `/api/v1/ingest-zip` | Safely extract and ingest bounded ZIP archives (`zipBase64`) |
| `POST` | `/api/v1/verify` | Verify evidence packet SHA-256 digests, hash chain, and manifest root hash |
| `GET` | `/api/v1/signing/public-key` | Export active Ed25519 public key PEM and SHA-256 fingerprint |
| `POST` | `/api/v1/sign` | Create a detached Ed25519 signature envelope for an evidence manifest |
| `POST` | `/api/v1/verify-signature` | Verify a detached Ed25519 signature envelope against an evidence packet |
| `POST` | `/api/v1/export/:format` | Export `pdf`, `pdfa`, `risk-pdf`, `audit-pdf`, `docx`, `md`, `json`, `csv`, `risks-csv`, or `gaps-csv` |
| `POST` | `/api/v1/rule-packs/validate` | Validate a custom regulatory rule pack JSON schema |
| `POST` | `/api/v1/rule-packs/diff` | Diff two custom regulatory rule pack versions |
| `POST` | `/api/v1/drift/compare` | Compare two technical file snapshots for historical drift |
| `GET` | `/api/v1/enterprise/status` | Inspect active KMS provider, rate-limiter mode, webhook readiness, and job queue stats |
| `POST` | `/api/v1/ingest-otel` | Authenticated OTLP/JSON webhook ingestion (requires `TECHFILE_WEBHOOK_SECRET`) |
| `POST` | `/api/v1/ingest-siem` | Authenticated SIEM JSON webhook ingestion (requires `TECHFILE_WEBHOOK_SECRET`) |
| `POST` | `/api/v1/jobs/export/:format` | Enqueue non-blocking background report export (`202 Accepted`) |
| `GET` | `/api/v1/jobs/:jobId` | Poll async background export job status |
| `GET` | `/api/v1/jobs/:jobId/download` | Download completed background export artifact |

---

## Security & Privacy Controls

- **Actor pseudonymization:** Optional SHA-256 prefix hashing of `user_id`, `operator_id`, and `session_id` before packaging.
- **Upload & archive safety:** 8 MB trace text limit, 50 MB / 50k-record streamed NDJSON/CSV cap, 10 MB base64 ZIP cap, max 50 entries, 12 MB uncompressed zip-bomb guard, path-traversal entry rejection, unsupported extension skipping, and entity-safe XML parsing.
- **Download & export hardening:** Strict `Content-Disposition` filename sanitization, nested validation/caps on `risks` and `oversightNotes`, and RFC-4180 CSV formula-injection neutralization (prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'`).
- **Signing honesty:** Ed25519 signatures load private key material from `TECHFILE_SIGNING_PRIVATE_KEY_PEM` when configured; otherwise an in-memory key pair is generated and explicitly flagged `key_source: "ephemeral_session"`.
- **API hygiene:** `x-powered-by` disabled, configurable `trust proxy`, per-IP sliding-window rate limiting, and clean JSON 400/404/500 responses without stack traces.

---

## Current Limitations & Roadmap

- **Local-only multi-system storage:** Browser workspaces and snapshots persist offline in `localStorage`. Hosted persistence, user accounts, and RBAC (e.g., **Cloud SQL / PostgreSQL**) are documented in [`FUTUREROADMAP.md`](./FUTUREROADMAP.md).
- **Ephemeral vs. org-KMS keys:** Without `TECHFILE_SIGNING_PRIVATE_KEY_PEM`, detached Ed25519 signatures use a per-session key suitable for workflow integrity checks rather than legal issuer identity. Cloud KMS / HSM integration is tracked in `FUTUREROADMAP.md`.

---

**CLOUD DYNASTY** · *Built on Vision. United by Purpose. Defined by Infinity.*
