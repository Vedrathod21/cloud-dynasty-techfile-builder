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

## Planned Phase H — Enterprise Ecosystem Extensions

- **External Key Management (KMS / HSM):** Replace ephemeral or env-var Ed25519 keys with AWS KMS, Google Cloud KMS, or Sigstore/Cosign signing and X.509 certificate chains for legally binding issuer authenticity.
- **Live Observability Connectors:** Read-only webhook/pull connectors for OpenTelemetry Collector, Datadog, cloud logging exports, and SIEM pipelines (added only with real testable credentials).
- **Distributed Rate Limiting & Background Workers:** Redis-backed rate limiting and async job queues for multi-hundred-megabyte compliance report builds.
- **PDF/A Archival Output & Automated Drift Regression:** Long-term archival PDF/A formatting and cross-version model drift alerting across historical trace batches.

---

**CLOUD DYNASTY** · *Built on Vision. United by Purpose. Defined by Infinity.*
