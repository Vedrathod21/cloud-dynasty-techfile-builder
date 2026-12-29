/**
 * Data models for TECHFILE BUILDER.
 * Aligned with EU AI Act Articles 9–15 and Annex IV.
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

export interface TraceEvent {
  event_id: string;
  timestamp: string; // ISO-8601
  source: string;
  category: EventCategory;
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
}

export interface AIActMapping {
  event_ids: string[];
  articles: AIActArticle[];
  annex_sections: AnnexIVSection[];
  evidence_type: string;
  description: string;
  confidence: number;
  notes?: string | null;
}

export interface EvidenceItem {
  item_id: string;
  title: string;
  category: string;
  articles: string[];
  annex_sections: string[];
  summary: string;
  details: Record<string, unknown>;
  source_events: string[];
  generated_at: string;
  integrity_hash?: string | null;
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
}

export interface TechnicalFileSection {
  section_id: string;
  annex_ref: AnnexIVSection;
  title: string;
  content: string;
  evidence_refs: string[];
  completeness: number;
  gaps: string[];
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
}
