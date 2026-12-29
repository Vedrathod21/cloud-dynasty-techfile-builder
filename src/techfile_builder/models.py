"""
Data models for TECHFILE BUILDER.
Aligned with EU AI Act Articles 9–15 and Annex IV.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class EventCategory(str, Enum):
    """High-level categories of runtime events relevant to AI Act evidence."""
    INFERENCE = "inference"
    HUMAN_OVERSIGHT = "human_oversight"
    DECISION = "decision"
    OVERRIDE = "override"
    ERROR = "error"
    SECURITY = "security"
    PERFORMANCE = "performance"
    DATA_ACCESS = "data_access"
    MODEL_UPDATE = "model_update"
    SYSTEM_HEALTH = "system_health"
    RISK_SIGNAL = "risk_signal"
    AUDIT = "audit"
    OTHER = "other"


class AIActArticle(str, Enum):
    """Relevant AI Act articles for mapping."""
    ART_9 = "Article 9 – Risk Management"
    ART_11 = "Article 11 – Technical Documentation (Annex IV)"
    ART_12 = "Article 12 – Record-keeping"
    ART_13 = "Article 13 – Transparency & Instructions"
    ART_14 = "Article 14 – Human Oversight"
    ART_15 = "Article 15 – Accuracy, Robustness & Cybersecurity"
    ANNEX_IV = "Annex IV – Technical File Elements"


class AnnexIVSection(str, Enum):
    """Annex IV technical documentation sections."""
    S1_GENERAL = "1. General description of the AI system"
    S2_DEVELOPMENT = "2. Detailed description of elements and development process"
    S3_MONITORING = "3. Monitoring, functioning and control"
    S4_METRICS = "4. Appropriateness of performance metrics"
    S5_RISK = "5. Risk management system (Article 9)"
    S6_CHANGES = "6. Lifecycle changes"
    S7_STANDARDS = "7. Applied standards and specifications"
    S8_CONFORMITY = "8. EU declaration of conformity"
    S9_POSTMARKET = "9. Post-market monitoring plan"


class TraceEvent(BaseModel):
    """A single normalized runtime trace / log event."""
    event_id: str
    timestamp: datetime
    source: str = Field(..., description="System, service or component that emitted the event")
    category: EventCategory
    severity: str = "info"  # debug|info|warning|error|critical
    message: str
    raw: Dict[str, Any] = Field(default_factory=dict)
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    model_version: Optional[str] = None
    input_hash: Optional[str] = None
    output_hash: Optional[str] = None
    decision: Optional[str] = None
    human_action: Optional[str] = None  # e.g. "override", "approve", "reject", "stop"
    risk_flag: Optional[bool] = None
    metrics: Dict[str, float] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)


class AIActMapping(BaseModel):
    """Mapping of an event (or set of events) to AI Act requirements."""
    event_ids: List[str]
    articles: List[AIActArticle]
    annex_sections: List[AnnexIVSection]
    evidence_type: str  # e.g. "log_record", "oversight_action", "performance_metric"
    description: str
    confidence: float = 1.0
    notes: Optional[str] = None


class EvidenceItem(BaseModel):
    """A single piece of audit-ready evidence."""
    item_id: str
    title: str
    category: str
    articles: List[str]
    annex_sections: List[str]
    summary: str
    details: Dict[str, Any] = Field(default_factory=dict)
    source_events: List[str] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    integrity_hash: Optional[str] = None


class EvidencePacket(BaseModel):
    """A collection of evidence items ready for reviewer consumption."""
    packet_id: str
    system_name: str
    system_version: str
    provider: str
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    period_start: Optional[datetime] = None
    period_end: Optional[datetime] = None
    items: List[EvidenceItem] = Field(default_factory=list)
    summary_stats: Dict[str, Any] = Field(default_factory=dict)
    brand: str = "CLOUD DYNASTY — TECHFILE BUILDER"


class TechnicalFileSection(BaseModel):
    """One section of the generated technical file (Annex IV aligned)."""
    section_id: str
    annex_ref: AnnexIVSection
    title: str
    content: str
    evidence_refs: List[str] = Field(default_factory=list)
    completeness: float = 0.0  # 0–1 estimated coverage
    gaps: List[str] = Field(default_factory=list)
    last_updated: datetime = Field(default_factory=datetime.utcnow)


class TechnicalFile(BaseModel):
    """Complete technical file structure."""
    file_id: str
    system_name: str
    system_version: str
    provider: str
    intended_purpose: str
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    sections: List[TechnicalFileSection] = Field(default_factory=list)
    evidence_packet: Optional[EvidencePacket] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
