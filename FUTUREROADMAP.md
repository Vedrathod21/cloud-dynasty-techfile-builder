# Future Roadmap — Cloud Dynasty TECHFILE BUILDER

This roadmap tracks planned **enterprise persistence & hosted multi-user capabilities** deferred beyond the offline/local v2.x architecture.

## Planned Phase G — Hosted Cloud Persistence & Accounts (Optional)

### Cloud SQL (PostgreSQL) Hosted Backend
> **Trigger:** Reply saying you want **PostgreSQL / Cloud SQL** when ready to enable hosted cloud persistence and multi-user accounts.

- **Database Engine:** Cloud SQL for PostgreSQL (managed relational SQL via Drizzle ORM with versioned migrations).
- **Planned Relational Schema:**
  - `organizations` & `users` (role-based access control: `admin`, `compliance_reviewer`, `engineer`, `auditor`)
  - `ai_systems` & `providers` (multi-system registry, lifecycle states, intended purpose versions)
  - `trace_batches` & `runtime_events` (indexed by `system_id`, `timestamp`, `category`, `model_version`)
  - `evidence_packets` & `evidence_items` (immutable snapshots with SHA-256 chain & optional Ed25519 signature envelope)
  - `technical_files` & `annex_sections` (versioned S1–S9 drafts, addressed gap checklists, reviewer narratives)
  - `risk_items` & `risk_history` (inherent/residual `P × I`, owner assignments, review schedules)
  - `oversight_decisions` & `audit_logs` (append-only approve / reject / escalate trail with authenticated operator identity)
  - `exported_reports` (report generation ledger with digest references and timestamps)
- **Operational Capabilities:**
  - Connection pooling, parameterized queries, transactional writes, and referential integrity
  - Automated backup & restore procedures + configurable data retention policies
  - Cross-device collaboration and server-side RBAC enforcement on every `/api/v1/*` route

*(Note: Firebase Firestore setup was declined by the project owner; the app remains offline/local-first for workspace persistence until Cloud SQL / PostgreSQL is explicitly requested.)*

## Shipped Enterprise Extensions (Phases H & I)

- **Native Cloud KMS Signing (`src/techfile/kms.ts`):** Native Google Cloud KMS (OAuth2 / RS256 service account JWT) and AWS KMS (SigV4) signing alongside HTTPS webhook KMS, with multi-algorithm verification (`Ed25519`, `ECDSA P-256/P-384`, `RSA-PSS/PKCS1`).
- **Live Observability Connectors (`src/techfile/connectors.ts`):** Authenticated OpenTelemetry OTLP/JSON and SIEM webhook ingestion endpoints (`/api/v1/ingest-otel`, `/api/v1/ingest-siem`).
- **Distributed Rate Limiting & Background Workers (`src/techfile/rateLimiter.ts`, `src/techfile/jobQueue.ts`):** Redis REST rate-limit store and async `202` report export queue.
- **Strict ISO 19005-2 PDF/A-2b & Drift Comparison (`src/techfile/reports/pdfa.ts`, `src/techfile/drift.ts`):** Embedded sRGB IEC61966-2.1 ICC OutputIntent, subsetted TrueType fonts, uncompressed XMP identification packet, and cross-batch drift reporting.

---

**CLOUD DYNASTY** · *Built on Vision. United by Purpose. Defined by Infinity.*
