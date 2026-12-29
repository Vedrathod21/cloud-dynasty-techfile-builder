/**
 * AI Act requirement mapper.
 * Maps normalized TraceEvents to Articles 9–15 and Annex IV sections.
 */

import {
  AIActArticle,
  AIActMapping,
  AnnexIVSection,
  EventCategory,
  TraceEvent,
} from "./models";

const OVERSIGHT_ACTIONS = new Set(["override", "reject", "stop", "halt", "intervene"]);

export class AIActMapper {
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

    if (event.human_action && OVERSIGHT_ACTIONS.has(event.human_action)) {
      if (!articles.includes(AIActArticle.ART_14)) articles.push(AIActArticle.ART_14);
      if (!annex.includes(AnnexIVSection.S3_MONITORING)) annex.push(AnnexIVSection.S3_MONITORING);
    }

    if (event.risk_flag) {
      if (!articles.includes(AIActArticle.ART_9)) articles.push(AIActArticle.ART_9);
      if (!annex.includes(AnnexIVSection.S5_RISK)) annex.push(AnnexIVSection.S5_RISK);
    }

    if (Object.keys(event.metrics).length > 0) {
      if (!articles.includes(AIActArticle.ART_15)) articles.push(AIActArticle.ART_15);
      if (!annex.includes(AnnexIVSection.S4_METRICS)) annex.push(AnnexIVSection.S4_METRICS);
    }

    return {
      event_ids: [event.event_id],
      articles,
      annex_sections: annex,
      evidence_type: this.evidenceType(event),
      description: this.describe(event),
      confidence: event.category !== EventCategory.OTHER ? 0.95 : 0.6,
    };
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
