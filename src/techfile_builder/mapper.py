"""
AI Act requirement mapper.
Maps normalized TraceEvents to Articles 9–15 and Annex IV sections.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Set

from .models import (
    AIActArticle,
    AIActMapping,
    AnnexIVSection,
    EventCategory,
    TraceEvent,
)


class AIActMapper:
    """Map runtime events to EU AI Act evidence categories."""

    # Category → Articles
    CATEGORY_TO_ARTICLES: Dict[EventCategory, List[AIActArticle]] = {
        EventCategory.INFERENCE: [AIActArticle.ART_12, AIActArticle.ART_15, AIActArticle.ANNEX_IV],
        EventCategory.HUMAN_OVERSIGHT: [AIActArticle.ART_14, AIActArticle.ART_12, AIActArticle.ANNEX_IV],
        EventCategory.DECISION: [AIActArticle.ART_12, AIActArticle.ART_13, AIActArticle.ART_14],
        EventCategory.OVERRIDE: [AIActArticle.ART_14, AIActArticle.ART_12, AIActArticle.ANNEX_IV],
        EventCategory.ERROR: [AIActArticle.ART_15, AIActArticle.ART_9, AIActArticle.ART_12],
        EventCategory.SECURITY: [AIActArticle.ART_15, AIActArticle.ART_9, AIActArticle.ART_12],
        EventCategory.PERFORMANCE: [AIActArticle.ART_15, AIActArticle.ART_11, AIActArticle.ANNEX_IV],
        EventCategory.DATA_ACCESS: [AIActArticle.ART_12, AIActArticle.ANNEX_IV],
        EventCategory.MODEL_UPDATE: [AIActArticle.ART_11, AIActArticle.ANNEX_IV, AIActArticle.ART_9],
        EventCategory.SYSTEM_HEALTH: [AIActArticle.ART_15, AIActArticle.ART_12],
        EventCategory.RISK_SIGNAL: [AIActArticle.ART_9, AIActArticle.ART_12, AIActArticle.ART_15],
        EventCategory.AUDIT: [AIActArticle.ART_12, AIActArticle.ART_11],
        EventCategory.OTHER: [AIActArticle.ART_12],
    }

    # Category → Annex IV sections
    CATEGORY_TO_ANNEX: Dict[EventCategory, List[AnnexIVSection]] = {
        EventCategory.INFERENCE: [AnnexIVSection.S3_MONITORING, AnnexIVSection.S2_DEVELOPMENT],
        EventCategory.HUMAN_OVERSIGHT: [AnnexIVSection.S3_MONITORING, AnnexIVSection.S2_DEVELOPMENT],
        EventCategory.DECISION: [AnnexIVSection.S3_MONITORING],
        EventCategory.OVERRIDE: [AnnexIVSection.S3_MONITORING],
        EventCategory.ERROR: [AnnexIVSection.S3_MONITORING, AnnexIVSection.S5_RISK],
        EventCategory.SECURITY: [AnnexIVSection.S2_DEVELOPMENT, AnnexIVSection.S5_RISK],
        EventCategory.PERFORMANCE: [AnnexIVSection.S4_METRICS, AnnexIVSection.S3_MONITORING],
        EventCategory.DATA_ACCESS: [AnnexIVSection.S2_DEVELOPMENT],
        EventCategory.MODEL_UPDATE: [AnnexIVSection.S6_CHANGES, AnnexIVSection.S2_DEVELOPMENT],
        EventCategory.SYSTEM_HEALTH: [AnnexIVSection.S3_MONITORING],
        EventCategory.RISK_SIGNAL: [AnnexIVSection.S5_RISK, AnnexIVSection.S3_MONITORING],
        EventCategory.AUDIT: [AnnexIVSection.S1_GENERAL, AnnexIVSection.S3_MONITORING],
        EventCategory.OTHER: [AnnexIVSection.S3_MONITORING],
    }

    def map_event(self, event: TraceEvent) -> AIActMapping:
        articles = self.CATEGORY_TO_ARTICLES.get(event.category, [AIActArticle.ART_12])
        annex = self.CATEGORY_TO_ANNEX.get(event.category, [AnnexIVSection.S3_MONITORING])

        # Enrich based on content
        if event.human_action in {"override", "reject", "stop", "halt", "intervene"}:
            if AIActArticle.ART_14 not in articles:
                articles = list(articles) + [AIActArticle.ART_14]
            if AnnexIVSection.S3_MONITORING not in annex:
                annex = list(annex) + [AnnexIVSection.S3_MONITORING]

        if event.risk_flag:
            if AIActArticle.ART_9 not in articles:
                articles = list(articles) + [AIActArticle.ART_9]
            if AnnexIVSection.S5_RISK not in annex:
                annex = list(annex) + [AnnexIVSection.S5_RISK]

        if event.metrics:
            if AIActArticle.ART_15 not in articles:
                articles = list(articles) + [AIActArticle.ART_15]
            if AnnexIVSection.S4_METRICS not in annex:
                annex = list(annex) + [AnnexIVSection.S4_METRICS]

        evidence_type = self._evidence_type(event)
        description = self._describe(event)

        return AIActMapping(
            event_ids=[event.event_id],
            articles=articles,
            annex_sections=annex,
            evidence_type=evidence_type,
            description=description,
            confidence=0.95 if event.category != EventCategory.OTHER else 0.6,
        )

    def map_batch(self, events: List[TraceEvent]) -> List[AIActMapping]:
        return [self.map_event(e) for e in events]

    def aggregate_by_article(self, mappings: List[AIActMapping]) -> Dict[str, List[AIActMapping]]:
        result: Dict[str, List[AIActMapping]] = defaultdict(list)
        for m in mappings:
            for a in m.articles:
                result[a.value].append(m)
        return dict(result)

    def aggregate_by_annex(self, mappings: List[AIActMapping]) -> Dict[str, List[AIActMapping]]:
        result: Dict[str, List[AIActMapping]] = defaultdict(list)
        for m in mappings:
            for s in m.annex_sections:
                result[s.value].append(m)
        return dict(result)

    def _evidence_type(self, event: TraceEvent) -> str:
        if event.category == EventCategory.HUMAN_OVERSIGHT or event.human_action:
            return "oversight_action"
        if event.category == EventCategory.PERFORMANCE or event.metrics:
            return "performance_metric"
        if event.category == EventCategory.SECURITY:
            return "security_event"
        if event.category == EventCategory.RISK_SIGNAL or event.risk_flag:
            return "risk_signal"
        if event.category == EventCategory.MODEL_UPDATE:
            return "lifecycle_change"
        if event.category in {EventCategory.INFERENCE, EventCategory.DECISION}:
            return "operational_log"
        return "general_log"

    def _describe(self, event: TraceEvent) -> str:
        parts = [f"[{event.category.value}] {event.message[:200]}"]
        if event.human_action:
            parts.append(f"Human action: {event.human_action}")
        if event.decision:
            parts.append(f"Decision: {event.decision}")
        if event.metrics:
            parts.append(f"Metrics: {event.metrics}")
        if event.risk_flag:
            parts.append("Risk flag raised")
        return " | ".join(parts)
