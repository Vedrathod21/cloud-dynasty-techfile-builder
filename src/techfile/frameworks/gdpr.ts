import { EventCategory, type FrameworkSummary, type TraceEvent } from "../models";
import { evaluateFramework, type FrameworkRule } from "./base";

export const GDPR_RULES: FrameworkRule[] = [
  {
    control_id: "Art. 5 / 25",
    control_title: "Data minimization & pseudonymization evidence",
    categories: [EventCategory.DATA_ACCESS, EventCategory.AUDIT],
    rationale: "Tracks feature/data access events and supports pseudonymized identifier packaging.",
  },
  {
    control_id: "Art. 22",
    control_title: "Automated decision-making & human intervention",
    categories: [EventCategory.DECISION, EventCategory.HUMAN_OVERSIGHT, EventCategory.OVERRIDE],
    requireHumanAction: true,
    rationale: "Documents human review, override, approval, and rejection around automated outputs.",
  },
  {
    control_id: "Art. 32",
    control_title: "Security of processing & incident signals",
    categories: [EventCategory.SECURITY, EventCategory.ERROR],
    rationale: "Captures access control checks, anomalous probes, and operational errors.",
  },
  {
    control_id: "Art. 35",
    control_title: "DPIA input signals (risk & fairness anomalies)",
    categories: [EventCategory.RISK_SIGNAL],
    requireRiskFlag: true,
    rationale: "Flags elevated risk or subgroup drift signals requiring impact assessment review.",
  },
];

export function mapGdpr(events: TraceEvent[]): FrameworkSummary {
  return evaluateFramework(
    "gdpr",
    "GDPR Documentation Links",
    "EU 2016/679 (v1.0 mapping)",
    "GDPR Articles 5, 22, 25, 32, 35",
    GDPR_RULES,
    events
  );
}

export * from "./iso_42001";
export * from "./iso_23894";
export * from "./nist_ai_rmf";
