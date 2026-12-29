import { EventCategory, type FrameworkSummary, type TraceEvent } from "../models";
import { evaluateFramework, type FrameworkRule } from "./base";

export const NIST_AI_RMF_RULES: FrameworkRule[] = [
  {
    control_id: "GOVERN 1.2",
    control_title: "Accountability & audit record trails",
    categories: [EventCategory.AUDIT, EventCategory.MODEL_UPDATE],
    rationale: "Demonstrates traceable operational records and change events for governance review.",
  },
  {
    control_id: "MAP 2.3",
    control_title: "Documented system context & data access",
    categories: [EventCategory.DATA_ACCESS, EventCategory.INFERENCE],
    rationale: "Logs feature/input access and inference context across emitting components.",
  },
  {
    control_id: "MEASURE 2.5",
    control_title: "Performance, accuracy & reliability metrics",
    categories: [EventCategory.PERFORMANCE, EventCategory.SYSTEM_HEALTH],
    requireMetrics: true,
    rationale: "Captures empirical runtime measurements relevant to trustworthiness evaluation.",
  },
  {
    control_id: "MEASURE 2.7",
    control_title: "AI system security & resilience",
    categories: [EventCategory.SECURITY, EventCategory.ERROR],
    rationale: "Surfaces adversarial probes, auth checks, timeouts, and fallback activations.",
  },
  {
    control_id: "MANAGE 2.4",
    control_title: "Operational overrides & risk response",
    categories: [EventCategory.OVERRIDE, EventCategory.HUMAN_OVERSIGHT, EventCategory.RISK_SIGNAL],
    requireRiskFlag: true,
    requireHumanAction: true,
    rationale: "Shows runtime risk flags and human intervention / emergency stop responses.",
  },
];

export function mapNistAiRmf(events: TraceEvent[]): FrameworkSummary {
  return evaluateFramework(
    "nist-ai-rmf",
    "NIST AI RMF",
    "1.0 (v1.0 mapping)",
    "NIST AI Risk Management Framework (AI 100-1)",
    NIST_AI_RMF_RULES,
    events
  );
}
