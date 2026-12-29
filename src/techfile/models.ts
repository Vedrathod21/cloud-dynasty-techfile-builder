/**
 * Data models for TECHFILE BUILDER.
 * Aligned with EU AI Act Articles 9–15 and Annex IV, with provenance tracking,
 * ingestion quality reporting, multi-framework controls, risk register, and analytics.
 */

export enum EventCategory {
  INFERENCE = "inference",
  HUMAN_OVERSIGHT = "human_oversight",
  DECISION = "decision",
  OVERRIDE = "override",
  ERROR = "error",
  SECURITY = "security",
  PERFORMANCE = "performance",
  DATA_ACCESS = "data_access",
  MODEL_UPDATE = "model_update",
  SYSTEM_HEALTH = "system_health",
  RISK_SIGNAL = "risk_signal",
  AUDIT = "audit",
  OTHER = "other",
}

export enum AIActArticle {
  ART_9 = "Article 9 – Risk Management",
  ART_11 = "Article 11 – Technical Documentation (Annex IV)",
  ART_12 = "Article 12 – Record-keeping",
  ART_13 = "Article 13 – Transparency & Instructions",
  ART_14 = "Article 14 – Human Oversight",
  ART_15 = "Article 15 – Accuracy, Robustness & Cybersecurity",
  ANNEX_IV = "Annex IV – Technical File Elements",
}

export enum AnnexIVSection {
  S1_GENERAL = "1. General description of the AI system",
  S2_DEVELOPMENT = "2. Detailed description of elements and development process",
  S3_MONITORING = "3. Monitoring, functioning and control",
  S4_METRICS = "4. Appropriateness of performance metrics",
  S5_RISK = "5. Risk management system (Article 9)",
  S6_CHANGES = "6. Lifecycle changes",
  S7_STANDARDS = "7. Applied standards and specifications",
  S8_CONFORMITY = "8. EU declaration of conformity",
  S9_POSTMARKET = "9. Post-market monitoring plan",
}

export type EvidenceProvenance =
  | "detected"
  | "inferred"
  | "manual"
  | "missing"
  | "requires_verification";

export type TimestampStatus = "valid" | "missing" | "invalid";

export interface TraceEvent {
  event_id: string;
  timestamp: string; // ISO-8601 when valid, or empty string when missing/invalid
  timestamp_status?: TimestampStatus;
  raw_timestamp?: string | null;
  source: string;
  category: EventCategory;
  category_source?: "explicit" | "heuristic" | "fallback";
  severity: string;
  message: string;
  raw: Record<string, unknown>;
  user_id?: string | null;
  session_id?: string | null;
  model_version?: string | null;
  input_hash?: string | null;
  output_hash?: string | null;
  decision?: string | null;
  human_action?: string | null;
  risk_flag?: boolean | null;
  metrics: Record<string, number>;
  tags: string[];
  event_hash?: string;
  duplicate_of?: string | null;
}

export interface IngestionIssue {
  line: number;
  source: string;
  reason: string;
  severity: "warning" | "error";
  snippet: string;
}

export interface IngestionReport {
  detected_format: "json" | "jsonl" | "csv" | "yaml" | "xml" | "zip" | "raw_text" | "empty";
  sources_processed: string[];
  total_records: number;
  valid_records: number;
  malformed_records: number;
  duplicate_count: number;
  missing_timestamp_count: number;
  invalid_timestamp_count: number;
  schema_warnings_count: number;
  quality_score: number; // 0–100 derived transparently from the breakdown below
  quality_formula: string;
  issues: IngestionIssue[];
}

export interface AIActMapping {
  event_ids: string[];
  articles: AIActArticle[];
  annex_sections: AnnexIVSection[];
  evidence_type: string;
  provenance: EvidenceProvenance;
  description: string;
  explanation: string;
  confidence: number;
  contradictions: string[];
  notes?: string | null;
}

export interface PolicyRuleDescriptor {
  id: string;
  category: string;
  trigger: string;
  articles: string[];
  annex_sections: string[];
  evidence_type: string;
}

export interface FrameworkControlMapping {
  framework_id: string;
  framework_name: string;
  version: string;
  source_ref: string;
  control_id: string;
  control_title: string;
  event_count: number;
  provenance: EvidenceProvenance;
  rationale: string;
}

export interface FrameworkSummary {
  framework_id: string;
  framework_name: string;
  version: string;
  source_ref: string;
  controls: FrameworkControlMapping[];
  disclaimer: string;
}

export interface ArticleCoverageRow {
  article: string;
  short_label: string;
  event_count: number;
  evidence_types: string[];
  annex_sections: string[];
  sample_event_ids: string[];
  provenance: EvidenceProvenance;
  needs_verification_count: number;
}

export interface HashChainEntry {
  index: number;
  item_id: string;
  content_hash: string;
  previous_hash: string;
  chain_hash: string;
}

export interface EvidenceItem {
  item_id: string;
  title: string;
  category: string;
  provenance: EvidenceProvenance;
  articles: string[];
  annex_sections: string[];
  summary: string;
  details: Record<string, unknown>;
  source_events: string[];
  total_source_events?: number;
  generated_at: string;
  integrity_hash?: string | null;
  contradictions?: string[];
}

export interface EvidencePacket {
  packet_id: string;
  system_name: string;
  system_version: string;
  provider: string;
  generated_at: string;
  period_start?: string | null;
  period_end?: string | null;
  items: EvidenceItem[];
  summary_stats: Record<string, unknown>;
  brand: string;
  redacted?: boolean;
  manifest_root_hash?: string;
  hash_chain?: HashChainEntry[];
  authenticity_note?: string;
}

export interface TechnicalFileSection {
  section_id: string;
  annex_ref: AnnexIVSection;
  title: string;
  content: string;
  reviewer_notes?: string;
  evidence_refs: string[];
  completeness: number;
  completeness_rationale?: string;
  provenance: EvidenceProvenance;
  gaps: string[];
  addressed_gaps?: string[];
  last_updated: string;
}

export interface TechnicalFile {
  file_id: string;
  system_name: string;
  system_version: string;
  provider: string;
  intended_purpose: string;
  generated_at: string;
  sections: TechnicalFileSection[];
  evidence_packet?: EvidencePacket | null;
  metadata: Record<string, unknown>;
  manifest_hash?: string;
}

export type RiskSeverityLevel = "low" | "medium" | "high" | "critical";

export interface RiskItem {
  risk_id: string;
  title: string;
  category: string;
  source_event_ids: string[];
  provenance: EvidenceProvenance;
  probability: number; // 1–5
  impact: number; // 1–5
  inherent_score: number; // probability * impact
  severity: RiskSeverityLevel;
  mitigation: string;
  residual_probability?: number | null;
  residual_impact?: number | null;
  residual_score?: number | null;
  owner: string;
  review_date: string;
  status: "open" | "mitigating" | "accepted" | "closed";
  rationale: string;
  history: Array<{ timestamp: string; note: string }>;
}

export interface AnalyticsSummary {
  total_events: number;
  error_count: number;
  error_rate: number | null; // null if 0 events
  oversight_count: number;
  override_count: number;
  stop_count: number;
  risk_flag_count: number;
  security_event_count: number;
  metrics_stats: Record<string, { count: number; mean: number; min: number; max: number; p95: number }>;
  timeline: Array<{ bucket: string; count: number; errors: number; risks: number }>;
  severity_distribution: Record<string, number>;
  model_versions: Array<{
    version: string;
    event_count: number;
    error_count: number;
    risk_flags: number;
    oversight_actions: number;
    avg_latency_ms: number | null;
    avg_confidence: number | null;
    avg_accuracy: number | null;
  }>;
  alerts: Array<{
    alert_id: string;
    severity: "warning" | "critical";
    metric: string;
    message: string;
    observed: number;
    threshold: number;
  }>;
  thresholds: {
    maxErrorRate: number;
    maxLatencyMs: number;
    minConfidence: number;
    maxRiskFlags: number;
  };
}

export type OversightActionStatus = "pending" | "approved" | "rejected" | "escalated";

export interface OversightDecisionRecord {
  event_id: string;
  status: OversightActionStatus;
  operator: string;
  note: string;
  updated_at: string;
  history: Array<{
    status: OversightActionStatus;
    operator: string;
    note: string;
    timestamp: string;
  }>;
}
