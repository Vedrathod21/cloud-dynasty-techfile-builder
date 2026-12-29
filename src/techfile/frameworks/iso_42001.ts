import { EventCategory, type FrameworkSummary, type TraceEvent } from "../models";
import { evaluateFramework, type FrameworkRule } from "./base";

export const ISO_42001_RULES: FrameworkRule[] = [
  {
    control_id: "A.6.2.6",
    control_title: "Operation and monitoring (logging & event records)",
    categories: [EventCategory.INFERENCE, EventCategory.DECISION, EventCategory.AUDIT, EventCategory.SYSTEM_HEALTH],
    rationale: "Links operational runtime traces and audit snapshots to continuous AI system monitoring.",
  },
  {
    control_id: "A.6.2.8",
    control_title: "AI system event logs",
    categories: [EventCategory.AUDIT, EventCategory.INFERENCE, EventCategory.ERROR, EventCategory.SECURITY],
    rationale: "Tracks generation of traceable runtime event records across services.",
  },
  {
    control_id: "A.6.2.5",
    control_title: "Deployment and lifecycle change tracking",
    categories: [EventCategory.MODEL_UPDATE],
    rationale: "Records model releases, canary rollouts, and version transitions.",
  },
  {
    control_id: "A.9.3",
    control_title: "Objectives and human oversight controls",
    categories: [EventCategory.HUMAN_OVERSIGHT, EventCategory.OVERRIDE],
    requireHumanAction: true,
    rationale: "Captures human reviews, overrides, approvals, and emergency stops.",
  },
  {
    control_id: "A.6.2.7",
    control_title: "AI system performance evaluation",
    categories: [EventCategory.PERFORMANCE],
    requireMetrics: true,
    rationale: "Aggregates latency, accuracy, error rate, and confidence metrics from runtime logs.",
  },
];

export function mapIso42001(events: TraceEvent[]): FrameworkSummary {
  return evaluateFramework(
    "iso-42001",
    "ISO/IEC 42001",
    "2023 (v1.0 mapping)",
    "ISO/IEC 42001:2023 Annex A — AI Management System",
    ISO_42001_RULES,
    events
  );
}
