import type { EventCategory, EvidenceProvenance, FrameworkControlMapping, FrameworkSummary, TraceEvent } from "../models";

export interface FrameworkRule {
  control_id: string;
  control_title: string;
  categories: EventCategory[];
  requireRiskFlag?: boolean;
  requireHumanAction?: boolean;
  requireMetrics?: boolean;
  rationale: string;
}

export function evaluateFramework(
  framework_id: string,
  framework_name: string,
  version: string,
  source_ref: string,
  rules: FrameworkRule[],
  events: TraceEvent[]
): FrameworkSummary {
  const controls: FrameworkControlMapping[] = rules.map((rule) => {
    const matched = events.filter((ev) => {
      if (rule.requireRiskFlag && ev.risk_flag) return true;
      if (rule.requireHumanAction && ev.human_action) return true;
      if (rule.requireMetrics && Object.keys(ev.metrics).length > 0) return true;
      return rule.categories.includes(ev.category);
    });

    let provenance: EvidenceProvenance = "missing";
    if (matched.length > 0) {
      const hasExplicit = matched.some((e) => e.category_source === "explicit");
      const hasRisk = matched.some((e) => Boolean(e.risk_flag));
      if (hasRisk) {
        provenance = "requires_verification";
      } else {
        provenance = hasExplicit ? "detected" : "inferred";
      }
    }

    return {
      framework_id,
      framework_name,
      version,
      source_ref,
      control_id: rule.control_id,
      control_title: rule.control_title,
      event_count: matched.length,
      provenance,
      rationale: rule.rationale,
    };
  });

  return {
    framework_id,
    framework_name,
    version,
    source_ref,
    controls,
    disclaimer:
      "Mapping is a traceability aid linking operational telemetry to framework control themes. It does not constitute legal certification or formal conformity.",
  };
}
