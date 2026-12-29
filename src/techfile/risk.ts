/**
 * AI Risk Management module.
 * Generates an initial risk register strictly from observed risk, security,
 * error, and emergency-stop signals in runtime traces. Residual risks are
 * never fabricated — they require explicit human entry.
 */

import { EventCategory, type RiskItem, type RiskSeverityLevel, type TraceEvent } from "./models";

export function scoreToSeverity(score: number): RiskSeverityLevel {
  if (score >= 16) return "critical";
  if (score >= 10) return "high";
  if (score >= 5) return "medium";
  return "low";
}

export function buildInitialRiskRegister(events: TraceEvent[]): RiskItem[] {
  const now = new Date().toISOString();
  const nextReview = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const risks: RiskItem[] = [];

  const relevant = events.filter(
    (e) =>
      Boolean(e.risk_flag) ||
      e.category === EventCategory.RISK_SIGNAL ||
      e.category === EventCategory.SECURITY ||
      e.severity === "error" ||
      e.severity === "critical" ||
      e.human_action === "stop" ||
      e.human_action === "halt"
  );

  // Deduplicate by thematic signature so repeated alerts group cleanly
  const grouped = new Map<string, TraceEvent[]>();
  for (const ev of relevant) {
    const key =
      ev.category === EventCategory.SECURITY
        ? "security"
        : ev.category === EventCategory.RISK_SIGNAL
        ? `risk_signal:${ev.tags.join(",") || ev.message.slice(0, 32)}`
        : ev.human_action === "stop" || ev.human_action === "halt"
        ? "emergency_stop"
        : ev.severity === "error" || ev.severity === "critical"
        ? "operational_error"
        : "flagged_inference";
    const list = grouped.get(key) ?? [];
    list.push(ev);
    grouped.set(key, list);
  }

  let index = 1;
  for (const [key, group] of grouped.entries()) {
    const hasCritical = group.some((e) => e.severity === "critical");
    const probability = Math.min(5, Math.max(1, group.length >= 4 ? 4 : group.length >= 2 ? 3 : 2));
    const impact =
      key === "emergency_stop" || hasCritical
        ? 5
        : key === "security" || key.startsWith("risk_signal")
        ? 4
        : 3;
    const score = probability * impact;

    const title =
      key === "security"
        ? "Security / adversarial input events"
        : key === "emergency_stop"
        ? "Supervisor emergency stop / halt triggered"
        : key === "operational_error"
        ? "Model call timeout / runtime error"
        : key.startsWith("risk_signal")
        ? group[0].message.slice(0, 90)
        : "High-stakes inference flagged for review";

    risks.push({
      risk_id: `RSK-${String(index).padStart(3, "0")}`,
      title,
      category: group[0].category,
      source_event_ids: group.map((e) => e.event_id),
      provenance: "requires_verification",
      probability,
      impact,
      inherent_score: score,
      severity: scoreToSeverity(score),
      mitigation: "",
      residual_probability: null,
      residual_impact: null,
      residual_score: null,
      owner: "Unassigned",
      review_date: nextReview,
      status: "open",
      rationale: `Derived from ${group.length} observed runtime event(s). Requires human risk-owner confirmation and documented mitigation before closure.`,
      history: [{ timestamp: now, note: `Auto-seeded from ${group.length} trace event(s).` }],
    });
    index += 1;
  }

  return risks.sort((a, b) => b.inherent_score - a.inherent_score);
}
