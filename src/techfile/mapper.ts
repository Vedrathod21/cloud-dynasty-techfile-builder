/**
 * AI Act requirement mapper — Governance Engine 2.0.
 * Maps normalized TraceEvents to Articles 9–15 and Annex IV sections with
 * explicit provenance tracking, mapping explanations, and contradiction detection.
 */

import {
  AIActArticle,
  type AIActMapping,
  AnnexIVSection,
  type ArticleCoverageRow,
  EventCategory,
  type EvidenceProvenance,
  type PolicyRuleDescriptor,
  type TraceEvent,
} from "./models";

const OVERSIGHT_ACTIONS = new Set(["override", "reject", "stop", "halt", "intervene"]);

export class AIActMapper {
  static readonly MAPPER_VERSION = "2.0.0";

  static readonly CATEGORY_TO_ARTICLES: Record<EventCategory, AIActArticle[]> = {
    [EventCategory.INFERENCE]: [AIActArticle.ART_12, AIActArticle.ART_15, AIActArticle.ANNEX_IV],
    [EventCategory.HUMAN_OVERSIGHT]: [AIActArticle.ART_14, AIActArticle.ART_12, AIActArticle.ANNEX_IV],
    [EventCategory.DECISION]: [AIActArticle.ART_12, AIActArticle.ART_13, AIActArticle.ART_14],
    [EventCategory.OVERRIDE]: [AIActArticle.ART_14, AIActArticle.ART_12, AIActArticle.ANNEX_IV],
    [EventCategory.ERROR]: [AIActArticle.ART_15, AIActArticle.ART_9, AIActArticle.ART_12],
    [EventCategory.SECURITY]: [AIActArticle.ART_15, AIActArticle.ART_9, AIActArticle.ART_12],
    [EventCategory.PERFORMANCE]: [AIActArticle.ART_15, AIActArticle.ART_11, AIActArticle.ANNEX_IV],
    [EventCategory.DATA_ACCESS]: [AIActArticle.ART_12, AIActArticle.ANNEX_IV],
    [EventCategory.MODEL_UPDATE]: [AIActArticle.ART_11, AIActArticle.ANNEX_IV, AIActArticle.ART_9],
    [EventCategory.SYSTEM_HEALTH]: [AIActArticle.ART_15, AIActArticle.ART_12],
    [EventCategory.RISK_SIGNAL]: [AIActArticle.ART_9, AIActArticle.ART_12, AIActArticle.ART_15],
    [EventCategory.AUDIT]: [AIActArticle.ART_12, AIActArticle.ART_11],
    [EventCategory.OTHER]: [AIActArticle.ART_12],
  };

  static readonly CATEGORY_TO_ANNEX: Record<EventCategory, AnnexIVSection[]> = {
    [EventCategory.INFERENCE]: [AnnexIVSection.S3_MONITORING, AnnexIVSection.S2_DEVELOPMENT],
    [EventCategory.HUMAN_OVERSIGHT]: [AnnexIVSection.S3_MONITORING, AnnexIVSection.S2_DEVELOPMENT],
    [EventCategory.DECISION]: [AnnexIVSection.S3_MONITORING],
    [EventCategory.OVERRIDE]: [AnnexIVSection.S3_MONITORING],
    [EventCategory.ERROR]: [AnnexIVSection.S3_MONITORING, AnnexIVSection.S5_RISK],
    [EventCategory.SECURITY]: [AnnexIVSection.S2_DEVELOPMENT, AnnexIVSection.S5_RISK],
    [EventCategory.PERFORMANCE]: [AnnexIVSection.S4_METRICS, AnnexIVSection.S3_MONITORING],
    [EventCategory.DATA_ACCESS]: [AnnexIVSection.S2_DEVELOPMENT],
    [EventCategory.MODEL_UPDATE]: [AnnexIVSection.S6_CHANGES, AnnexIVSection.S2_DEVELOPMENT],
    [EventCategory.SYSTEM_HEALTH]: [AnnexIVSection.S3_MONITORING],
    [EventCategory.RISK_SIGNAL]: [AnnexIVSection.S5_RISK, AnnexIVSection.S3_MONITORING],
    [EventCategory.AUDIT]: [AnnexIVSection.S1_GENERAL, AnnexIVSection.S3_MONITORING],
    [EventCategory.OTHER]: [AnnexIVSection.S3_MONITORING],
  };

  mapEvent(event: TraceEvent): AIActMapping {
    const articles = [...(AIActMapper.CATEGORY_TO_ARTICLES[event.category] ?? [AIActArticle.ART_12])];
    const annex = [...(AIActMapper.CATEGORY_TO_ANNEX[event.category] ?? [AnnexIVSection.S3_MONITORING])];
    const reasons: string[] = [
      event.category_source === "explicit"
        ? `Explicit category '${event.category}' matched RULE-${event.category.toUpperCase()}.`
        : event.category_source === "heuristic"
        ? `Heuristic keyword match inferred category '${event.category}'.`
        : `Unclassified event routed to baseline Article 12 record-keeping.`,
    ];

    if (event.human_action && OVERSIGHT_ACTIONS.has(event.human_action)) {
      if (!articles.includes(AIActArticle.ART_14)) articles.push(AIActArticle.ART_14);
      if (!annex.includes(AnnexIVSection.S3_MONITORING)) annex.push(AnnexIVSection.S3_MONITORING);
      reasons.push(`Enriched with Article 14 due to human_action='${event.human_action}'.`);
    }

    if (event.risk_flag) {
      if (!articles.includes(AIActArticle.ART_9)) articles.push(AIActArticle.ART_9);
      if (!annex.includes(AnnexIVSection.S5_RISK)) annex.push(AnnexIVSection.S5_RISK);
      reasons.push("Enriched with Article 9 / Annex IV §5 due to risk_flag=true.");
    }

    if (Object.keys(event.metrics).length > 0) {
      if (!articles.includes(AIActArticle.ART_15)) articles.push(AIActArticle.ART_15);
      if (!annex.includes(AnnexIVSection.S4_METRICS)) annex.push(AnnexIVSection.S4_METRICS);
      reasons.push(
        `Enriched with Article 15 / Annex IV §4 due to numeric metrics (${Object.keys(event.metrics).join(", ")}).`
      );
    }

    const contradictions = this.detectContradictions(event);
    let provenance: EvidenceProvenance = "inferred";
    if (contradictions.length > 0 || event.timestamp_status !== "valid" || event.category === EventCategory.OTHER) {
      provenance = "requires_verification";
    } else if (event.category_source === "explicit") {
      provenance = "detected";
    } else {
      provenance = "inferred";
    }

    const confidence =
      contradictions.length > 0
        ? 0.55
        : event.category === EventCategory.OTHER
        ? 0.45
        : event.category_source === "explicit"
        ? 0.95
        : 0.78;

    return {
      event_ids: [event.event_id],
      articles,
      annex_sections: annex,
      evidence_type: this.evidenceType(event),
      provenance,
      description: this.describe(event),
      explanation: reasons.join(" "),
      confidence,
      contradictions,
    };
  }

  private detectContradictions(event: TraceEvent): string[] {
    const issues: string[] = [];
    if (event.human_action === "approve" && event.risk_flag) {
      issues.push("Human action 'approve' occurred while risk_flag=true — verify override rationale.");
    }
    if (event.human_action === "approve" && (event.severity === "error" || event.severity === "critical")) {
      issues.push(`Human approval recorded on a '${event.severity}' severity event.`);
    }
    if (event.category === EventCategory.OVERRIDE && !event.human_action) {
      issues.push("Override category declared without specifying human_action.");
    }
    if (event.human_action && OVERSIGHT_ACTIONS.has(event.human_action) && !event.user_id) {
      issues.push(`Oversight action '${event.human_action}' missing operator user_id / operator_id.`);
    }
    if (event.duplicate_of) {
      issues.push(`Duplicate event_id matches earlier event '${event.duplicate_of}'.`);
    }
    return issues;
  }

  mapBatch(events: TraceEvent[]): AIActMapping[] {
    return events.map((e) => this.mapEvent(e));
  }

  aggregateByArticle(mappings: AIActMapping[]): Record<string, AIActMapping[]> {
    const result: Record<string, AIActMapping[]> = {};
    for (const m of mappings) {
      for (const a of m.articles) {
        if (!result[a]) result[a] = [];
        result[a].push(m);
      }
    }
    return result;
  }

  aggregateByAnnex(mappings: AIActMapping[]): Record<string, AIActMapping[]> {
    const result: Record<string, AIActMapping[]> = {};
    for (const m of mappings) {
      for (const s of m.annex_sections) {
        if (!result[s]) result[s] = [];
        result[s].push(m);
      }
    }
    return result;
  }

  buildArticleCoverage(mappings: AIActMapping[]): ArticleCoverageRow[] {
    const grouped = this.aggregateByArticle(mappings);
    return Object.values(AIActArticle).map((article) => {
      const list = grouped[article] ?? [];
      const needsVerificationCount = list.filter((m) => m.provenance === "requires_verification").length;
      let provenance: EvidenceProvenance = "missing";
      if (list.length > 0) {
        if (needsVerificationCount > 0) {
          provenance = "requires_verification";
        } else if (list.some((m) => m.provenance === "detected")) {
          provenance = "detected";
        } else {
          provenance = "inferred";
        }
      }
      return {
        article,
        short_label: article.split("–")[0].trim(),
        event_count: list.length,
        evidence_types: Array.from(new Set(list.map((m) => m.evidence_type))).sort(),
        annex_sections: Array.from(new Set(list.flatMap((m) => m.annex_sections))).sort(),
        sample_event_ids: Array.from(new Set(list.flatMap((m) => m.event_ids))).slice(0, 6),
        provenance,
        needs_verification_count: needsVerificationCount,
      };
    });
  }

  getPolicyRules(): PolicyRuleDescriptor[] {
    const rules: PolicyRuleDescriptor[] = Object.values(EventCategory).map((category) => {
      const articles = AIActMapper.CATEGORY_TO_ARTICLES[category] ?? [AIActArticle.ART_12];
      const annex = AIActMapper.CATEGORY_TO_ANNEX[category] ?? [AnnexIVSection.S3_MONITORING];
      let evidenceType = "general_log";
      if (category === EventCategory.HUMAN_OVERSIGHT || category === EventCategory.OVERRIDE) {
        evidenceType = "oversight_action";
      } else if (category === EventCategory.PERFORMANCE) {
        evidenceType = "performance_metric";
      } else if (category === EventCategory.SECURITY) {
        evidenceType = "security_event";
      } else if (category === EventCategory.RISK_SIGNAL) {
        evidenceType = "risk_signal";
      } else if (category === EventCategory.MODEL_UPDATE) {
        evidenceType = "lifecycle_change";
      } else if (category === EventCategory.INFERENCE || category === EventCategory.DECISION) {
        evidenceType = "operational_log";
      }
      return {
        id: `RULE-${category.toUpperCase()}`,
        category,
        trigger: `category == "${category}"`,
        articles: [...articles],
        annex_sections: [...annex],
        evidence_type: evidenceType,
      };
    });

    rules.push(
      {
        id: "RULE-ENRICH-OVERSIGHT",
        category: "enrichment",
        trigger: 'human_action in {"override", "reject", "stop", "halt", "intervene"}',
        articles: [AIActArticle.ART_14],
        annex_sections: [AnnexIVSection.S3_MONITORING],
        evidence_type: "oversight_action",
      },
      {
        id: "RULE-ENRICH-RISK",
        category: "enrichment",
        trigger: "risk_flag == true",
        articles: [AIActArticle.ART_9],
        annex_sections: [AnnexIVSection.S5_RISK],
        evidence_type: "risk_signal",
      },
      {
        id: "RULE-ENRICH-METRICS",
        category: "enrichment",
        trigger: "metrics object is non-empty",
        articles: [AIActArticle.ART_15],
        annex_sections: [AnnexIVSection.S4_METRICS],
        evidence_type: "performance_metric",
      }
    );

    return rules;
  }

  private evidenceType(event: TraceEvent): string {
    if (event.category === EventCategory.HUMAN_OVERSIGHT || event.human_action) {
      return "oversight_action";
    }
    if (event.category === EventCategory.PERFORMANCE || Object.keys(event.metrics).length > 0) {
      return "performance_metric";
    }
    if (event.category === EventCategory.SECURITY) {
      return "security_event";
    }
    if (event.category === EventCategory.RISK_SIGNAL || event.risk_flag) {
      return "risk_signal";
    }
    if (event.category === EventCategory.MODEL_UPDATE) {
      return "lifecycle_change";
    }
    if (event.category === EventCategory.INFERENCE || event.category === EventCategory.DECISION) {
      return "operational_log";
    }
    return "general_log";
  }

  private describe(event: TraceEvent): string {
    const parts = [`[${event.category}] ${event.message.slice(0, 200)}`];
    if (event.human_action) parts.push(`Human action: ${event.human_action}`);
    if (event.decision) parts.push(`Decision: ${event.decision}`);
    if (Object.keys(event.metrics).length > 0) {
      parts.push(`Metrics: ${JSON.stringify(event.metrics)}`);
    }
    if (event.risk_flag) parts.push("Risk flag raised");
    return parts.join(" | ");
  }
}
