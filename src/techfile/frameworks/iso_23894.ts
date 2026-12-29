import { EventCategory, type FrameworkSummary, type TraceEvent } from "../models";
import { evaluateFramework, type FrameworkRule } from "./base";

export const ISO_23894_RULES: FrameworkRule[] = [
  {
    control_id: "6.3.2",
    control_title: "Risk identification from operational signals",
    categories: [EventCategory.RISK_SIGNAL, EventCategory.SECURITY, EventCategory.ERROR],
    requireRiskFlag: true,
    rationale: "Captures anomalies, adversarial probes, fairness alerts, and operational failures.",
  },
  {
    control_id: "6.4",
    control_title: "Risk analysis & severity telemetry",
    categories: [EventCategory.ERROR, EventCategory.RISK_SIGNAL],
    requireMetrics: true,
    rationale: "Links quantitative telemetry (latency spikes, error rates) to risk evaluation.",
  },
  {
    control_id: "6.5",
    control_title: "Risk treatment via human intervention",
    categories: [EventCategory.OVERRIDE, EventCategory.HUMAN_OVERSIGHT],
    requireHumanAction: true,
    rationale: "Evidences runtime risk mitigation through operator override or halt controls.",
  },
  {
    control_id: "6.6",
    control_title: "Monitoring and review across versions",
    categories: [EventCategory.MODEL_UPDATE, EventCategory.AUDIT, EventCategory.PERFORMANCE],
    rationale: "Supports iterative risk review after model updates and performance evaluations.",
  },
];

export function mapIso23894(events: TraceEvent[]): FrameworkSummary {
  return evaluateFramework(
    "iso-23894",
    "ISO/IEC 23894",
    "2023 (v1.0 mapping)",
    "ISO/IEC 23894:2023 — Guidance on Risk Management",
    ISO_23894_RULES,
    events
  );
}
