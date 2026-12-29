"""
Technical File & Evidence Packet Generator.
Produces audit-ready structures from mapped events.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from .mapper import AIActMapper
from .models import (
    AnnexIVSection,
    EvidenceItem,
    EvidencePacket,
    TechnicalFile,
    TechnicalFileSection,
    TraceEvent,
)


class TechnicalFileGenerator:
    """Generate Annex-IV aligned technical file sections and evidence packets."""

    def __init__(self, system_name: str, system_version: str, provider: str, intended_purpose: str):
        self.system_name = system_name
        self.system_version = system_version
        self.provider = provider
        self.intended_purpose = intended_purpose
        self.mapper = AIActMapper()

    def generate(
        self,
        events: List[TraceEvent],
        period_start: Optional[datetime] = None,
        period_end: Optional[datetime] = None,
    ) -> TechnicalFile:
        mappings = self.mapper.map_batch(events)
        packet = self._build_evidence_packet(events, mappings, period_start, period_end)
        sections = self._build_sections(events, mappings, packet)

        return TechnicalFile(
            file_id=f"TF-{uuid.uuid4().hex[:12].upper()}",
            system_name=self.system_name,
            system_version=self.system_version,
            provider=self.provider,
            intended_purpose=self.intended_purpose,
            sections=sections,
            evidence_packet=packet,
            metadata={
                "event_count": len(events),
                "mapping_count": len(mappings),
                "generator": "TECHFILE BUILDER v1.0.0",
                "brand": "CLOUD DYNASTY",
            },
        )

    def _build_evidence_packet(
        self,
        events: List[TraceEvent],
        mappings: List,
        period_start: Optional[datetime],
        period_end: Optional[datetime],
    ) -> EvidencePacket:
        items: List[EvidenceItem] = []
        by_type: Dict[str, List] = defaultdict(list)

        for event, mapping in zip(events, mappings):
            by_type[mapping.evidence_type].append((event, mapping))

        for etype, pairs in by_type.items():
            # Aggregate similar evidence
            sample_events = pairs[:20]  # limit per type for readability
            event_ids = [e.event_id for e, _ in sample_events]
            articles = sorted({a.value for _, m in sample_events for a in m.articles})
            annex = sorted({s.value for _, m in sample_events for s in m.annex_sections})

            details = {
                "count": len(pairs),
                "sample_messages": [e.message[:120] for e, _ in sample_events[:5]],
                "severities": dict(Counter(e.severity for e, _ in pairs)),
                "sources": list({e.source for e, _ in pairs})[:10],
                "human_actions": list({e.human_action for e, _ in pairs if e.human_action})[:10],
                "metrics_summary": self._summarize_metrics([e for e, _ in pairs]),
            }

            content = json.dumps(details, default=str, sort_keys=True)
            integrity = hashlib.sha256(content.encode()).hexdigest()[:16]

            items.append(
                EvidenceItem(
                    item_id=f"EV-{uuid.uuid4().hex[:8].upper()}",
                    title=f"{etype.replace('_', ' ').title()} Evidence ({len(pairs)} events)",
                    category=etype,
                    articles=articles,
                    annex_sections=annex,
                    summary=f"Aggregated {len(pairs)} runtime events of type '{etype}' mapped to AI Act requirements.",
                    details=details,
                    source_events=event_ids,
                    integrity_hash=integrity,
                )
            )

        stats = {
            "total_events": len(events),
            "evidence_items": len(items),
            "categories": dict(Counter(e.category.value for e in events)),
            "severity_distribution": dict(Counter(e.severity for e in events)),
            "oversight_actions": sum(1 for e in events if e.human_action),
            "risk_flags": sum(1 for e in events if e.risk_flag),
            "unique_model_versions": list({e.model_version for e in events if e.model_version}),
        }

        return EvidencePacket(
            packet_id=f"PKT-{uuid.uuid4().hex[:10].upper()}",
            system_name=self.system_name,
            system_version=self.system_version,
            provider=self.provider,
            period_start=period_start or (min(e.timestamp for e in events) if events else None),
            period_end=period_end or (max(e.timestamp for e in events) if events else None),
            items=items,
            summary_stats=stats,
        )

    def _build_sections(
        self,
        events: List[TraceEvent],
        mappings: List,
        packet: EvidencePacket,
    ) -> List[TechnicalFileSection]:
        annex_agg = self.mapper.aggregate_by_annex(mappings)
        sections: List[TechnicalFileSection] = []

        # Section 1 – General description (mostly static + derived)
        s1_content = self._section_general(events)
        sections.append(
            TechnicalFileSection(
                section_id="S1",
                annex_ref=AnnexIVSection.S1_GENERAL,
                title=AnnexIVSection.S1_GENERAL.value,
                content=s1_content,
                evidence_refs=[i.item_id for i in packet.items if "general" in i.category or "audit" in i.category],
                completeness=0.85,
                gaps=["Full user-interface screenshots and hardware photos require manual attachment."],
            )
        )

        # Section 2 – Development & elements (derived where possible)
        s2_content = self._section_development(events)
        sections.append(
            TechnicalFileSection(
                section_id="S2",
                annex_ref=AnnexIVSection.S2_DEVELOPMENT,
                title=AnnexIVSection.S2_DEVELOPMENT.value,
                content=s2_content,
                evidence_refs=[i.item_id for i in packet.items if i.category in {"lifecycle_change", "operational_log"}],
                completeness=0.55,
                gaps=[
                    "Full design specifications, training methodology and data sheets require provider input.",
                    "Third-party model provenance must be supplied separately.",
                ],
            )
        )

        # Section 3 – Monitoring, functioning, control (strong from logs)
        s3_content = self._section_monitoring(events, packet)
        sections.append(
            TechnicalFileSection(
                section_id="S3",
                annex_ref=AnnexIVSection.S3_MONITORING,
                title=AnnexIVSection.S3_MONITORING.value,
                content=s3_content,
                evidence_refs=[i.item_id for i in packet.items],
                completeness=0.90,
                gaps=["Detailed capability/limitation statements for specific demographic groups require additional analysis."],
            )
        )

        # Section 4 – Metrics appropriateness
        s4_content = self._section_metrics(events)
        sections.append(
            TechnicalFileSection(
                section_id="S4",
                annex_ref=AnnexIVSection.S4_METRICS,
                title=AnnexIVSection.S4_METRICS.value,
                content=s4_content,
                evidence_refs=[i.item_id for i in packet.items if i.category == "performance_metric"],
                completeness=0.70 if any(e.metrics for e in events) else 0.30,
                gaps=["Justification of metric choice relative to intended purpose must be validated by domain experts."],
            )
        )

        # Section 5 – Risk management
        s5_content = self._section_risk(events, packet)
        sections.append(
            TechnicalFileSection(
                section_id="S5",
                annex_ref=AnnexIVSection.S5_RISK,
                title=AnnexIVSection.S5_RISK.value,
                content=s5_content,
                evidence_refs=[i.item_id for i in packet.items if i.category in {"risk_signal", "security_event", "error"}],
                completeness=0.65,
                gaps=["Full Article 9 risk management system description (identification, evaluation, mitigation, residual risk) requires dedicated risk documentation."],
            )
        )

        # Section 6 – Lifecycle changes
        s6_content = self._section_changes(events)
        sections.append(
            TechnicalFileSection(
                section_id="S6",
                annex_ref=AnnexIVSection.S6_CHANGES,
                title=AnnexIVSection.S6_CHANGES.value,
                content=s6_content,
                evidence_refs=[i.item_id for i in packet.items if i.category == "lifecycle_change"],
                completeness=0.75 if any(e.category.value == "model_update" for e in events) else 0.40,
                gaps=["Complete change log and impact assessment for substantial modifications required."],
            )
        )

        # Section 7 – Standards (placeholder)
        sections.append(
            TechnicalFileSection(
                section_id="S7",
                annex_ref=AnnexIVSection.S7_STANDARDS,
                title=AnnexIVSection.S7_STANDARDS.value,
                content=(
                    "Standards and technical specifications applied (to be completed by provider):\n"
                    "- No harmonised standards automatically detected from runtime traces.\n"
                    "- Provider must list applied standards (e.g. ISO/IEC 23894, ISO/IEC 42001, sectoral norms) "
                    "or describe alternative solutions meeting Chapter III Section 2 requirements."
                ),
                evidence_refs=[],
                completeness=0.15,
                gaps=["Provider declaration of applied standards is mandatory."],
            )
        )

        # Section 8 – Declaration of conformity (placeholder)
        sections.append(
            TechnicalFileSection(
                section_id="S8",
                annex_ref=AnnexIVSection.S8_CONFORMITY,
                title=AnnexIVSection.S8_CONFORMITY.value,
                content=(
                    "EU Declaration of Conformity (Article 47) – to be issued by the provider after conformity assessment.\n"
                    "This technical file supports the declaration. The declaration itself is a separate legal instrument."
                ),
                evidence_refs=[],
                completeness=0.10,
                gaps=["Signed EU Declaration of Conformity required."],
            )
        )

        # Section 9 – Post-market monitoring
        s9_content = self._section_postmarket(events, packet)
        sections.append(
            TechnicalFileSection(
                section_id="S9",
                annex_ref=AnnexIVSection.S9_POSTMARKET,
                title=AnnexIVSection.S9_POSTMARKET.value,
                content=s9_content,
                evidence_refs=[i.item_id for i in packet.items],
                completeness=0.60,
                gaps=["Formal post-market monitoring plan (Article 72) and reporting procedures must be documented."],
            )
        )

        return sections

    def _section_general(self, events: List[TraceEvent]) -> str:
        versions = sorted({e.model_version for e in events if e.model_version}) or [self.system_version]
        sources = sorted({e.source for e in events})
        return (
            f"**System name:** {self.system_name}\n"
            f"**Provider:** {self.provider}\n"
            f"**Version(s) observed in traces:** {', '.join(versions)}\n"
            f"**Intended purpose:** {self.intended_purpose}\n\n"
            f"**Components / services observed emitting traces:** {', '.join(sources) or 'N/A'}\n\n"
            "This section is partially auto-populated from runtime traces. "
            "Full description of interaction with external hardware/software, market forms, "
            "target hardware, UI description and deployer instructions must be completed by the provider."
        )

    def _section_development(self, events: List[TraceEvent]) -> str:
        updates = [e for e in events if e.category.value == "model_update"]
        return (
            "Runtime traces provide limited insight into development process.\n\n"
            f"**Model / component versions observed:** {', '.join(sorted({e.model_version for e in events if e.model_version}) or ['unknown'])}\n"
            f"**Update / lifecycle events recorded:** {len(updates)}\n\n"
            "Provider must supply:\n"
            "- Development methods and steps (including third-party pre-trained systems)\n"
            "- Design specifications, algorithms, key design choices and trade-offs\n"
            "- System architecture and computational resources\n"
            "- Data requirements, training/validation/test datasets and governance\n"
            "- Human oversight design measures (Article 14)\n"
            "- Cybersecurity measures (Article 15)"
        )

    def _section_monitoring(self, events: List[TraceEvent], packet: EvidencePacket) -> str:
        oversight = sum(1 for e in events if e.human_action or e.category.value == "human_oversight")
        errors = sum(1 for e in events if e.severity in {"error", "critical"})
        risk = sum(1 for e in events if e.risk_flag)
        return (
            f"**Automatic logging capability (Article 12):** Demonstrated by {len(events)} recorded events.\n"
            f"**Human oversight actions observed:** {oversight}\n"
            f"**Error / critical events:** {errors}\n"
            f"**Risk signals raised:** {risk}\n\n"
            "Logging capabilities enable:\n"
            "- Identification of situations that may present a risk (Article 79) or substantial modification\n"
            "- Support for post-market monitoring (Article 72)\n"
            "- Monitoring of system operation by deployers (Article 26)\n\n"
            "Evidence packet contains aggregated operational logs, oversight actions, performance metrics "
            "and risk signals suitable for reviewer inspection."
        )

    def _section_metrics(self, events: List[TraceEvent]) -> str:
        all_metrics: Dict[str, List[float]] = defaultdict(list)
        for e in events:
            for k, v in e.metrics.items():
                all_metrics[k].append(v)
        lines = ["**Observed runtime metrics (from traces):**\n"]
        if not all_metrics:
            lines.append("No numeric performance metrics were present in the supplied traces.\n")
        else:
            for k, vals in sorted(all_metrics.items()):
                avg = sum(vals) / len(vals)
                lines.append(f"- {k}: n={len(vals)}, mean={avg:.4f}, min={min(vals):.4f}, max={max(vals):.4f}")
        lines.append(
            "\nProvider must declare the levels of accuracy and relevant accuracy metrics in the instructions for use "
            "(Article 15(3)) and justify their appropriateness for the intended purpose (Annex IV §4)."
        )
        return "\n".join(lines)

    def _section_risk(self, events: List[TraceEvent], packet: EvidencePacket) -> str:
        risk_events = [e for e in events if e.risk_flag or e.category.value in {"risk_signal", "security", "error"}]
        return (
            f"**Risk-related events observed in period:** {len(risk_events)}\n\n"
            "Runtime traces contribute to continuous risk monitoring. "
            "A complete Article 9 risk management system description must include:\n"
            "- Known and reasonably foreseeable risks to health, safety and fundamental rights\n"
            "- Risk estimation and evaluation\n"
            "- Risk management measures and residual risk\n"
            "- Testing and validation under real-world conditions\n"
            "- Iterative update of the risk management system\n\n"
            "Evidence items of type risk_signal, security_event and error provide supporting operational data."
        )

    def _section_changes(self, events: List[TraceEvent]) -> str:
        updates = [e for e in events if e.category.value == "model_update"]
        versions = sorted({e.model_version for e in events if e.model_version})
        return (
            f"**Lifecycle / update events recorded:** {len(updates)}\n"
            f"**Versions observed:** {', '.join(versions) or 'N/A'}\n\n"
            "Provider must maintain a complete log of relevant changes made throughout the system lifecycle, "
            "including substantial modifications that may require a new conformity assessment."
        )

    def _section_postmarket(self, events: List[TraceEvent], packet: EvidencePacket) -> str:
        return (
            "Runtime traces and the generated evidence packet form a practical foundation for post-market monitoring "
            "(Article 72). Continuous collection of operational logs, performance metrics, human oversight actions "
            "and risk signals enables detection of performance drift, emerging risks and the need for corrective action.\n\n"
            "Provider / deployer must formalise the post-market monitoring plan, reporting channels to authorities, "
            "and retention of logs (minimum six months under Articles 19 and 26)."
        )

    def _summarize_metrics(self, events: List[TraceEvent]) -> Dict[str, Any]:
        all_m: Dict[str, List[float]] = defaultdict(list)
        for e in events:
            for k, v in e.metrics.items():
                all_m[k].append(v)
        return {
            k: {"count": len(vs), "mean": sum(vs) / len(vs), "min": min(vs), "max": max(vs)}
            for k, vs in all_m.items()
        }
