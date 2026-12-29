/**
 * Technical File & Evidence Packet Generator.
 * Produces audit-ready structures from mapped events.
 */

import crypto from "node:crypto";
import { AIActMapper } from "./mapper";
import {
  AIActMapping,
  AnnexIVSection,
  EvidenceItem,
  EvidencePacket,
  TechnicalFile,
  TechnicalFileSection,
  TraceEvent,
} from "./models";

export class TechnicalFileGenerator {
  private systemName: string;
  private systemVersion: string;
  private provider: string;
  private intendedPurpose: string;
  private mapper = new AIActMapper();

  constructor(
    systemName: string,
    systemVersion: string,
    provider: string,
    intendedPurpose: string
  ) {
    this.systemName = systemName;
    this.systemVersion = systemVersion;
    this.provider = provider;
    this.intendedPurpose = intendedPurpose;
  }

  generate(
    events: TraceEvent[],
    periodStart?: string | null,
    periodEnd?: string | null
  ): TechnicalFile {
    const mappings = this.mapper.mapBatch(events);
    const packet = this.buildEvidencePacket(events, mappings, periodStart, periodEnd);
    const sections = this.buildSections(events, packet);

    return {
      file_id: `TF-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
      system_name: this.systemName,
      system_version: this.systemVersion,
      provider: this.provider,
      intended_purpose: this.intendedPurpose,
      generated_at: new Date().toISOString(),
      sections,
      evidence_packet: packet,
      metadata: {
        event_count: events.length,
        mapping_count: mappings.length,
        generator: "TECHFILE BUILDER v1.0.0",
        brand: "CLOUD DYNASTY",
      },
    };
  }

  private buildEvidencePacket(
    events: TraceEvent[],
    mappings: AIActMapping[],
    periodStart?: string | null,
    periodEnd?: string | null
  ): EvidencePacket {
    const items: EvidenceItem[] = [];
    const byType = new Map<string, Array<{ event: TraceEvent; mapping: AIActMapping }>>();

    for (let i = 0; i < events.length; i += 1) {
      const event = events[i];
      const mapping = mappings[i];
      const list = byType.get(mapping.evidence_type) ?? [];
      list.push({ event, mapping });
      byType.set(mapping.evidence_type, list);
    }

    for (const [etype, pairs] of byType.entries()) {
      const sampleEvents = pairs.slice(0, 20);
      const eventIds = sampleEvents.map((p) => p.event.event_id);
      const articles = Array.from(
        new Set(sampleEvents.flatMap((p) => p.mapping.articles))
      ).sort();
      const annex = Array.from(
        new Set(sampleEvents.flatMap((p) => p.mapping.annex_sections))
      ).sort();

      const severities: Record<string, number> = {};
      for (const p of pairs) {
        severities[p.event.severity] = (severities[p.event.severity] ?? 0) + 1;
      }

      const details = {
        count: pairs.length,
        sample_messages: sampleEvents.slice(0, 5).map((p) => p.event.message.slice(0, 120)),
        severities,
        sources: Array.from(new Set(pairs.map((p) => p.event.source))).slice(0, 10),
        human_actions: Array.from(
          new Set(pairs.map((p) => p.event.human_action).filter((x): x is string => Boolean(x)))
        ).slice(0, 10),
        metrics_summary: this.summarizeMetrics(pairs.map((p) => p.event)),
      };

      const sortedContent = JSON.stringify(details, Object.keys(details).sort());
      const integrity = crypto.createHash("sha256").update(sortedContent).digest("hex").slice(0, 16);
      const label = etype
        .split("_")
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
        .join(" ");

      items.push({
        item_id: `EV-${crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase()}`,
        title: `${label} Evidence (${pairs.length} events)`,
        category: etype,
        articles,
        annex_sections: annex,
        summary: `Aggregated ${pairs.length} runtime events of type '${etype}' mapped to AI Act requirements.`,
        details,
        source_events: eventIds,
        generated_at: new Date().toISOString(),
        integrity_hash: integrity,
      });
    }

    const categories: Record<string, number> = {};
    const severityDistribution: Record<string, number> = {};
    for (const e of events) {
      categories[e.category] = (categories[e.category] ?? 0) + 1;
      severityDistribution[e.severity] = (severityDistribution[e.severity] ?? 0) + 1;
    }

    const timestamps = events.map((e) => e.timestamp).sort();

    return {
      packet_id: `PKT-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`,
      system_name: this.systemName,
      system_version: this.systemVersion,
      provider: this.provider,
      generated_at: new Date().toISOString(),
      period_start: periodStart ?? (timestamps.length ? timestamps[0] : null),
      period_end: periodEnd ?? (timestamps.length ? timestamps[timestamps.length - 1] : null),
      items,
      summary_stats: {
        total_events: events.length,
        evidence_items: items.length,
        categories,
        severity_distribution: severityDistribution,
        oversight_actions: events.filter((e) => Boolean(e.human_action)).length,
        risk_flags: events.filter((e) => Boolean(e.risk_flag)).length,
        unique_model_versions: Array.from(
          new Set(events.map((e) => e.model_version).filter((v): v is string => Boolean(v)))
        ),
      },
      brand: "CLOUD DYNASTY — TECHFILE BUILDER",
    };
  }

  private buildSections(events: TraceEvent[], packet: EvidencePacket): TechnicalFileSection[] {
    const now = new Date().toISOString();
    const sections: TechnicalFileSection[] = [];

    sections.push({
      section_id: "S1",
      annex_ref: AnnexIVSection.S1_GENERAL,
      title: AnnexIVSection.S1_GENERAL,
      content: this.sectionGeneral(events),
      evidence_refs: packet.items
        .filter((i) => i.category.includes("general") || i.category.includes("audit"))
        .map((i) => i.item_id),
      completeness: 0.85,
      gaps: ["Full user-interface screenshots and hardware photos require manual attachment."],
      last_updated: now,
    });

    sections.push({
      section_id: "S2",
      annex_ref: AnnexIVSection.S2_DEVELOPMENT,
      title: AnnexIVSection.S2_DEVELOPMENT,
      content: this.sectionDevelopment(events),
      evidence_refs: packet.items
        .filter((i) => i.category === "lifecycle_change" || i.category === "operational_log")
        .map((i) => i.item_id),
      completeness: 0.55,
      gaps: [
        "Full design specifications, training methodology and data sheets require provider input.",
        "Third-party model provenance must be supplied separately.",
      ],
      last_updated: now,
    });

    sections.push({
      section_id: "S3",
      annex_ref: AnnexIVSection.S3_MONITORING,
      title: AnnexIVSection.S3_MONITORING,
      content: this.sectionMonitoring(events),
      evidence_refs: packet.items.map((i) => i.item_id),
      completeness: 0.9,
      gaps: [
        "Detailed capability/limitation statements for specific demographic groups require additional analysis.",
      ],
      last_updated: now,
    });

    const hasMetrics = events.some((e) => Object.keys(e.metrics).length > 0);
    sections.push({
      section_id: "S4",
      annex_ref: AnnexIVSection.S4_METRICS,
      title: AnnexIVSection.S4_METRICS,
      content: this.sectionMetrics(events),
      evidence_refs: packet.items
        .filter((i) => i.category === "performance_metric")
        .map((i) => i.item_id),
      completeness: hasMetrics ? 0.7 : 0.3,
      gaps: [
        "Justification of metric choice relative to intended purpose must be validated by domain experts.",
      ],
      last_updated: now,
    });

    sections.push({
      section_id: "S5",
      annex_ref: AnnexIVSection.S5_RISK,
      title: AnnexIVSection.S5_RISK,
      content: this.sectionRisk(events),
      evidence_refs: packet.items
        .filter((i) => ["risk_signal", "security_event", "error"].includes(i.category))
        .map((i) => i.item_id),
      completeness: 0.65,
      gaps: [
        "Full Article 9 risk management system description (identification, evaluation, mitigation, residual risk) requires dedicated risk documentation.",
      ],
      last_updated: now,
    });

    const hasModelUpdates = events.some((e) => e.category === "model_update");
    sections.push({
      section_id: "S6",
      annex_ref: AnnexIVSection.S6_CHANGES,
      title: AnnexIVSection.S6_CHANGES,
      content: this.sectionChanges(events),
      evidence_refs: packet.items
        .filter((i) => i.category === "lifecycle_change")
        .map((i) => i.item_id),
      completeness: hasModelUpdates ? 0.75 : 0.4,
      gaps: ["Complete change log and impact assessment for substantial modifications required."],
      last_updated: now,
    });

    sections.push({
      section_id: "S7",
      annex_ref: AnnexIVSection.S7_STANDARDS,
      title: AnnexIVSection.S7_STANDARDS,
      content:
        "Standards and technical specifications applied (to be completed by provider):\n" +
        "- No harmonised standards automatically detected from runtime traces.\n" +
        "- Provider must list applied standards (e.g. ISO/IEC 23894, ISO/IEC 42001, sectoral norms) " +
        "or describe alternative solutions meeting Chapter III Section 2 requirements.",
      evidence_refs: [],
      completeness: 0.15,
      gaps: ["Provider declaration of applied standards is mandatory."],
      last_updated: now,
    });

    sections.push({
      section_id: "S8",
      annex_ref: AnnexIVSection.S8_CONFORMITY,
      title: AnnexIVSection.S8_CONFORMITY,
      content:
        "EU Declaration of Conformity (Article 47) – to be issued by the provider after conformity assessment.\n" +
        "This technical file supports the declaration. The declaration itself is a separate legal instrument.",
      evidence_refs: [],
      completeness: 0.1,
      gaps: ["Signed EU Declaration of Conformity required."],
      last_updated: now,
    });

    sections.push({
      section_id: "S9",
      annex_ref: AnnexIVSection.S9_POSTMARKET,
      title: AnnexIVSection.S9_POSTMARKET,
      content: this.sectionPostmarket(),
      evidence_refs: packet.items.map((i) => i.item_id),
      completeness: 0.6,
      gaps: ["Formal post-market monitoring plan (Article 72) and reporting procedures must be documented."],
      last_updated: now,
    });

    return sections;
  }

  private sectionGeneral(events: TraceEvent[]): string {
    const versionsSet = Array.from(
      new Set(events.map((e) => e.model_version).filter((v): v is string => Boolean(v)))
    ).sort();
    const versions = versionsSet.length ? versionsSet : [this.systemVersion];
    const sources = Array.from(new Set(events.map((e) => e.source))).sort();

    return (
      `**System name:** ${this.systemName}\n` +
      `**Provider:** ${this.provider}\n` +
      `**Version(s) observed in traces:** ${versions.join(", ")}\n` +
      `**Intended purpose:** ${this.intendedPurpose}\n\n` +
      `**Components / services observed emitting traces:** ${sources.join(", ") || "N/A"}\n\n` +
      "This section is partially auto-populated from runtime traces. " +
      "Full description of interaction with external hardware/software, market forms, " +
      "target hardware, UI description and deployer instructions must be completed by the provider."
    );
  }

  private sectionDevelopment(events: TraceEvent[]): string {
    const updates = events.filter((e) => e.category === "model_update");
    const versions = Array.from(
      new Set(events.map((e) => e.model_version).filter((v): v is string => Boolean(v)))
    ).sort();

    return (
      "Runtime traces provide limited insight into development process.\n\n" +
      `**Model / component versions observed:** ${versions.length ? versions.join(", ") : "unknown"}\n` +
      `**Update / lifecycle events recorded:** ${updates.length}\n\n` +
      "Provider must supply:\n" +
      "- Development methods and steps (including third-party pre-trained systems)\n" +
      "- Design specifications, algorithms, key design choices and trade-offs\n" +
      "- System architecture and computational resources\n" +
      "- Data requirements, training/validation/test datasets and governance\n" +
      "- Human oversight design measures (Article 14)\n" +
      "- Cybersecurity measures (Article 15)"
    );
  }

  private sectionMonitoring(events: TraceEvent[]): string {
    const oversight = events.filter(
      (e) => Boolean(e.human_action) || e.category === "human_oversight"
    ).length;
    const errors = events.filter((e) => e.severity === "error" || e.severity === "critical").length;
    const risk = events.filter((e) => Boolean(e.risk_flag)).length;

    return (
      `**Automatic logging capability (Article 12):** Demonstrated by ${events.length} recorded events.\n` +
      `**Human oversight actions observed:** ${oversight}\n` +
      `**Error / critical events:** ${errors}\n` +
      `**Risk signals raised:** ${risk}\n\n` +
      "Logging capabilities enable:\n" +
      "- Identification of situations that may present a risk (Article 79) or substantial modification\n" +
      "- Support for post-market monitoring (Article 72)\n" +
      "- Monitoring of system operation by deployers (Article 26)\n\n" +
      "Evidence packet contains aggregated operational logs, oversight actions, performance metrics " +
      "and risk signals suitable for reviewer inspection."
    );
  }

  private sectionMetrics(events: TraceEvent[]): string {
    const allMetrics = new Map<string, number[]>();
    for (const e of events) {
      for (const [k, v] of Object.entries(e.metrics)) {
        const arr = allMetrics.get(k) ?? [];
        arr.push(v);
        allMetrics.set(k, arr);
      }
    }

    const lines = ["**Observed runtime metrics (from traces):**\n"];
    if (allMetrics.size === 0) {
      lines.push("No numeric performance metrics were present in the supplied traces.\n");
    } else {
      for (const k of Array.from(allMetrics.keys()).sort()) {
        const vals = allMetrics.get(k)!;
        const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
        const min = Math.min(...vals);
        const max = Math.max(...vals);
        lines.push(
          `- ${k}: n=${vals.length}, mean=${avg.toFixed(4)}, min=${min.toFixed(4)}, max=${max.toFixed(4)}`
        );
      }
    }
    lines.push(
      "\nProvider must declare the levels of accuracy and relevant accuracy metrics in the instructions for use " +
        "(Article 15(3)) and justify their appropriateness for the intended purpose (Annex IV §4)."
    );
    return lines.join("\n");
  }

  private sectionRisk(events: TraceEvent[]): string {
    const riskEvents = events.filter(
      (e) => Boolean(e.risk_flag) || ["risk_signal", "security", "error"].includes(e.category)
    );

    return (
      `**Risk-related events observed in period:** ${riskEvents.length}\n\n` +
      "Runtime traces contribute to continuous risk monitoring. " +
      "A complete Article 9 risk management system description must include:\n" +
      "- Known and reasonably foreseeable risks to health, safety and fundamental rights\n" +
      "- Risk estimation and evaluation\n" +
      "- Risk management measures and residual risk\n" +
      "- Testing and validation under real-world conditions\n" +
      "- Iterative update of the risk management system\n\n" +
      "Evidence items of type risk_signal, security_event and error provide supporting operational data."
    );
  }

  private sectionChanges(events: TraceEvent[]): string {
    const updates = events.filter((e) => e.category === "model_update");
    const versions = Array.from(
      new Set(events.map((e) => e.model_version).filter((v): v is string => Boolean(v)))
    ).sort();

    return (
      `**Lifecycle / update events recorded:** ${updates.length}\n` +
      `**Versions observed:** ${versions.join(", ") || "N/A"}\n\n` +
      "Provider must maintain a complete log of relevant changes made throughout the system lifecycle, " +
      "including substantial modifications that may require a new conformity assessment."
    );
  }

  private sectionPostmarket(): string {
    return (
      "Runtime traces and the generated evidence packet form a practical foundation for post-market monitoring " +
      "(Article 72). Continuous collection of operational logs, performance metrics, human oversight actions " +
      "and risk signals enables detection of performance drift, emerging risks and the need for corrective action.\n\n" +
      "Provider / deployer must formalise the post-market monitoring plan, reporting channels to authorities, " +
      "and retention of logs (minimum six months under Articles 19 and 26)."
    );
  }

  private summarizeMetrics(
    events: TraceEvent[]
  ): Record<string, { count: number; mean: number; min: number; max: number }> {
    const allM = new Map<string, number[]>();
    for (const e of events) {
      for (const [k, v] of Object.entries(e.metrics)) {
        const arr = allM.get(k) ?? [];
        arr.push(v);
        allM.set(k, arr);
      }
    }
    const result: Record<string, { count: number; mean: number; min: number; max: number }> = {};
    for (const [k, vs] of allM.entries()) {
      result[k] = {
        count: vs.length,
        mean: vs.reduce((a, b) => a + b, 0) / vs.length,
        min: Math.min(...vs),
        max: Math.max(...vs),
      };
    }
    return result;
  }
}
