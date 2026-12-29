/**
 * Technical File & Evidence Packet Generator (v2.0).
 * Fixes recursive-hash and >20-event truncation bugs, adds tamper-evident
 * SHA-256 hash chain + manifest root hash, and computes honest evidence-driven
 * completeness scores instead of static placeholders.
 */

import crypto from "node:crypto";
import {
  buildHashChain,
  computeEvidenceItemHash,
  computeTechnicalFileManifestHash,
} from "./integrity";
import { AIActMapper } from "./mapper";
import {
  type AIActMapping,
  AnnexIVSection,
  type EvidenceItem,
  type EvidencePacket,
  type EvidenceProvenance,
  type TechnicalFile,
  type TechnicalFileSection,
  type TraceEvent,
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
    periodEnd?: string | null,
    options?: { redacted?: boolean }
  ): TechnicalFile {
    const mappings = this.mapper.mapBatch(events);
    const packet = this.buildEvidencePacket(
      events,
      mappings,
      periodStart,
      periodEnd,
      Boolean(options?.redacted)
    );
    const sections = this.buildSections(events, packet);

    const tf: TechnicalFile = {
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
        redacted: Boolean(options?.redacted),
        mapper_version: AIActMapper.MAPPER_VERSION,
        generator: "TECHFILE BUILDER v2.0.0",
        brand: "CLOUD DYNASTY",
      },
    };

    tf.manifest_hash = computeTechnicalFileManifestHash(tf);
    return tf;
  }

  private buildEvidencePacket(
    events: TraceEvent[],
    mappings: AIActMapping[],
    periodStart?: string | null,
    periodEnd?: string | null,
    redacted = false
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

    for (const [etype, pairs] of Array.from(byType.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
      // Aggregate regulatory articles, annex sections, severities, and metrics over ALL events
      // (fixes the prior 20-event truncation bug!).
      const articles = Array.from(
        new Set(pairs.flatMap((p) => p.mapping.articles))
      ).sort();
      const annex = Array.from(
        new Set(pairs.flatMap((p) => p.mapping.annex_sections))
      ).sort();
      const contradictions = Array.from(
        new Set(pairs.flatMap((p) => p.mapping.contradictions))
      );

      const severities: Record<string, number> = {};
      for (const p of pairs) {
        severities[p.event.severity] = (severities[p.event.severity] ?? 0) + 1;
      }

      const allSources = Array.from(new Set(pairs.map((p) => p.event.source))).sort();
      const allActions = Array.from(
        new Set(pairs.map((p) => p.event.human_action).filter((x): x is string => Boolean(x)))
      ).sort();

      const provenance: EvidenceProvenance =
        contradictions.length > 0 || pairs.some((p) => p.mapping.provenance === "requires_verification")
          ? "requires_verification"
          : pairs.some((p) => p.mapping.provenance === "detected")
          ? "detected"
          : "inferred";

      const eventIds = pairs.slice(0, 50).map((p) => p.event.event_id);
      const details = {
        count: pairs.length,
        sample_messages: pairs.slice(0, 5).map((p) => p.event.message.slice(0, 140)),
        severities,
        sources: allSources.slice(0, 20),
        total_sources: allSources.length,
        human_actions: allActions.slice(0, 20),
        metrics_summary: this.summarizeMetrics(pairs.map((p) => p.event)),
      };

      const label = etype
        .split("_")
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
        .join(" ");

      const itemBase = {
        category: etype,
        articles,
        annex_sections: annex,
        details,
        source_events: eventIds,
      };
      const integrityHash = computeEvidenceItemHash(itemBase);

      items.push({
        item_id: `EV-${crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase()}`,
        title: `${label} Evidence (${pairs.length} events)`,
        category: etype,
        provenance,
        articles,
        annex_sections: annex,
        summary: `Aggregated ${pairs.length} runtime events of type '${etype}' mapped to AI Act requirements.`,
        details,
        source_events: eventIds,
        total_source_events: pairs.length,
        generated_at: new Date().toISOString(),
        integrity_hash: integrityHash,
        contradictions,
      });
    }

    const categories: Record<string, number> = {};
    const severityDistribution: Record<string, number> = {};
    for (const e of events) {
      categories[e.category] = (categories[e.category] ?? 0) + 1;
      severityDistribution[e.severity] = (severityDistribution[e.severity] ?? 0) + 1;
    }

    const validTimestamps = events
      .filter((e) => e.timestamp_status === "valid" && e.timestamp)
      .map((e) => e.timestamp)
      .sort();

    const { chain, root_hash } = buildHashChain(items);

    return {
      packet_id: `PKT-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`,
      system_name: this.systemName,
      system_version: this.systemVersion,
      provider: this.provider,
      generated_at: new Date().toISOString(),
      period_start: periodStart ?? (validTimestamps.length ? validTimestamps[0] : null),
      period_end:
        periodEnd ?? (validTimestamps.length ? validTimestamps[validTimestamps.length - 1] : null),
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
        ).sort(),
        contradictions_count: items.reduce((acc, i) => acc + (i.contradictions?.length ?? 0), 0),
      },
      brand: "CLOUD DYNASTY — TECHFILE BUILDER",
      redacted,
      manifest_root_hash: root_hash,
      hash_chain: chain,
      authenticity_note:
        "SHA-256 digests and hash chains verify packet integrity against tampering after generation. " +
        "They do not constitute legal authenticity or signer identity without an external digital signature.",
    };
  }

  private buildSections(events: TraceEvent[], packet: EvidencePacket): TechnicalFileSection[] {
    const now = new Date().toISOString();
    const hasEvents = events.length > 0;
    const hasMeta =
      Boolean(this.systemName.trim()) &&
      Boolean(this.provider.trim()) &&
      Boolean(this.intendedPurpose.trim());
    const hasVersions = events.some((e) => Boolean(e.model_version));
    const hasOversight = events.some(
      (e) => Boolean(e.human_action) || e.category === "human_oversight" || e.category === "override"
    );
    const hasMetrics = events.some((e) => Object.keys(e.metrics).length > 0);
    const hasRiskSignals = events.some(
      (e) => Boolean(e.risk_flag) || e.category === "risk_signal" || e.category === "security"
    );
    const hasModelUpdates = events.some((e) => e.category === "model_update");
    const hasAuditLogs = events.some((e) => e.category === "audit");

    const sections: TechnicalFileSection[] = [];

    // S1: General description
    const s1Score = hasMeta ? (hasEvents ? (hasVersions ? 0.75 : 0.6) : 0.35) : 0.15;
    sections.push({
      section_id: "S1",
      annex_ref: AnnexIVSection.S1_GENERAL,
      title: AnnexIVSection.S1_GENERAL,
      content: this.sectionGeneral(events),
      evidence_refs: packet.items
        .filter((i) => i.category.includes("general") || i.category.includes("audit"))
        .map((i) => i.item_id),
      completeness: s1Score,
      completeness_rationale: hasEvents
        ? "Derived from declared system metadata plus observed emitting components and model versions."
        : "Declared metadata present, but no runtime trace events were supplied.",
      provenance: hasEvents ? "detected" : "manual",
      gaps: [
        "Full user-interface screenshots and hardware photos require manual attachment.",
        "Interaction description with external hardware/software requires provider input.",
      ],
      last_updated: now,
    });

    // S2: Development process
    const s2Score = hasEvents ? (hasVersions && hasModelUpdates ? 0.45 : hasVersions ? 0.3 : 0.2) : 0.0;
    sections.push({
      section_id: "S2",
      annex_ref: AnnexIVSection.S2_DEVELOPMENT,
      title: AnnexIVSection.S2_DEVELOPMENT,
      content: this.sectionDevelopment(events),
      evidence_refs: packet.items
        .filter((i) => i.category === "lifecycle_change" || i.category === "operational_log")
        .map((i) => i.item_id),
      completeness: s2Score,
      completeness_rationale: hasEvents
        ? "Runtime logs only reveal version strings and updates — design specs and training data sheets cannot be inferred from traces."
        : "No runtime trace evidence supplied.",
      provenance: hasEvents ? "inferred" : "missing",
      gaps: [
        "Full design specifications, training methodology and data sheets require provider input.",
        "Third-party model provenance must be supplied separately.",
      ],
      last_updated: now,
    });

    // S3: Monitoring, functioning and control
    const s3Score = !hasEvents
      ? 0.0
      : Math.min(
          0.85,
          0.35 + (hasOversight ? 0.25 : 0) + (hasAuditLogs ? 0.15 : 0) + (hasRiskSignals ? 0.1 : 0)
        );
    sections.push({
      section_id: "S3",
      annex_ref: AnnexIVSection.S3_MONITORING,
      title: AnnexIVSection.S3_MONITORING,
      content: this.sectionMonitoring(events),
      evidence_refs: packet.items.map((i) => i.item_id),
      completeness: Number(s3Score.toFixed(2)),
      completeness_rationale: hasEvents
        ? `Scored from presence of automatic logs (+35%), human oversight (+${hasOversight ? 25 : 0}%), audit snapshots (+${hasAuditLogs ? 15 : 0}%), and risk signals (+${hasRiskSignals ? 10 : 0}%).`
        : "No runtime trace events supplied to demonstrate automatic logging.",
      provenance: !hasEvents ? "missing" : hasOversight ? "detected" : "requires_verification",
      gaps: [
        "Detailed capability/limitation statements for specific demographic groups require additional analysis.",
        ...(!hasOversight ? ["No human oversight actions were detected in the supplied traces."] : []),
      ],
      last_updated: now,
    });

    // S4: Metrics appropriateness
    const s4Score = !hasEvents ? 0.0 : hasMetrics ? 0.65 : 0.1;
    sections.push({
      section_id: "S4",
      annex_ref: AnnexIVSection.S4_METRICS,
      title: AnnexIVSection.S4_METRICS,
      content: this.sectionMetrics(events),
      evidence_refs: packet.items
        .filter((i) => i.category === "performance_metric")
        .map((i) => i.item_id),
      completeness: s4Score,
      completeness_rationale: hasMetrics
        ? "Numeric runtime metrics were observed; appropriateness justification still requires domain expert review."
        : "No numeric performance metrics were detected in the supplied traces.",
      provenance: !hasEvents ? "missing" : hasMetrics ? "detected" : "missing",
      gaps: ["Justification of metric choice relative to intended purpose must be validated by domain experts."],
      last_updated: now,
    });

    // S5: Risk management
    const s5Score = !hasEvents ? 0.0 : hasRiskSignals ? 0.55 : 0.2;
    sections.push({
      section_id: "S5",
      annex_ref: AnnexIVSection.S5_RISK,
      title: AnnexIVSection.S5_RISK,
      content: this.sectionRisk(events),
      evidence_refs: packet.items
        .filter((i) => ["risk_signal", "security_event", "general_log"].includes(i.category))
        .map((i) => i.item_id),
      completeness: s5Score,
      completeness_rationale: hasRiskSignals
        ? "Operational risk/security signals were detected; full Article 9 risk management documentation must be supplied manually."
        : hasEvents
        ? "No explicit risk or security signals were detected in this batch — verify monitoring coverage."
        : "No runtime trace evidence supplied.",
      provenance: !hasEvents ? "missing" : hasRiskSignals ? "requires_verification" : "inferred",
      gaps: [
        "Full Article 9 risk management system description (identification, evaluation, mitigation, residual risk) requires dedicated risk documentation.",
      ],
      last_updated: now,
    });

    // S6: Lifecycle changes
    const s6Score = !hasEvents ? 0.0 : hasModelUpdates ? 0.65 : hasVersions ? 0.35 : 0.1;
    sections.push({
      section_id: "S6",
      annex_ref: AnnexIVSection.S6_CHANGES,
      title: AnnexIVSection.S6_CHANGES,
      content: this.sectionChanges(events),
      evidence_refs: packet.items
        .filter((i) => i.category === "lifecycle_change")
        .map((i) => i.item_id),
      completeness: s6Score,
      completeness_rationale: hasModelUpdates
        ? "Lifecycle/update events recorded in traces; substantial modification impact assessments remain manual."
        : "No model update events recorded in this batch.",
      provenance: !hasEvents ? "missing" : hasModelUpdates ? "detected" : "inferred",
      gaps: ["Complete change log and impact assessment for substantial modifications required."],
      last_updated: now,
    });

    // S7: Applied standards (never auto-detected from logs)
    sections.push({
      section_id: "S7",
      annex_ref: AnnexIVSection.S7_STANDARDS,
      title: AnnexIVSection.S7_STANDARDS,
      content:
        "Standards and technical specifications applied (to be completed by provider):\n" +
        "- No harmonised standards can be proven from runtime traces alone.\n" +
        "- Provider must list applied standards (e.g. ISO/IEC 23894, ISO/IEC 42001, sectoral norms) " +
        "or describe alternative solutions meeting Chapter III Section 2 requirements.",
      evidence_refs: [],
      completeness: 0.0,
      completeness_rationale: "Requires explicit provider declaration of applied harmonised standards.",
      provenance: "missing",
      gaps: ["Provider declaration of applied standards is mandatory."],
      last_updated: now,
    });

    // S8: EU Declaration of Conformity (legal instrument)
    sections.push({
      section_id: "S8",
      annex_ref: AnnexIVSection.S8_CONFORMITY,
      title: AnnexIVSection.S8_CONFORMITY,
      content:
        "EU Declaration of Conformity (Article 47) – to be issued by the provider after conformity assessment.\n" +
        "This technical file supports the declaration. The declaration itself is a separate legal instrument.",
      evidence_refs: [],
      completeness: 0.0,
      completeness_rationale: "Separate signed legal instrument outside the scope of runtime telemetry.",
      provenance: "missing",
      gaps: ["Signed EU Declaration of Conformity required."],
      last_updated: now,
    });

    // S9: Post-market monitoring
    const s9Score = !hasEvents ? 0.0 : hasMetrics && hasOversight ? 0.5 : 0.25;
    sections.push({
      section_id: "S9",
      annex_ref: AnnexIVSection.S9_POSTMARKET,
      title: AnnexIVSection.S9_POSTMARKET,
      content: this.sectionPostmarket(),
      evidence_refs: packet.items.map((i) => i.item_id),
      completeness: s9Score,
      completeness_rationale: hasEvents
        ? "Operational logs provide telemetry inputs, but a formal Article 72 plan and authority reporting process require manual documentation."
        : "No runtime monitoring evidence supplied.",
      provenance: hasEvents ? "inferred" : "missing",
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
      `System name: ${this.systemName}\n` +
      `Provider: ${this.provider}\n` +
      `Version(s) observed in traces: ${versions.join(", ")}\n` +
      `Intended purpose: ${this.intendedPurpose}\n\n` +
      `Components / services observed emitting traces: ${sources.join(", ") || "N/A"}\n\n` +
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
      `Model / component versions observed: ${versions.length ? versions.join(", ") : "none observed"}\n` +
      `Update / lifecycle events recorded: ${updates.length}\n\n` +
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
      `Automatic logging capability (Article 12): ${events.length} recorded events.\n` +
      `Human oversight actions observed: ${oversight}\n` +
      `Error / critical events: ${errors}\n` +
      `Risk signals raised: ${risk}\n\n` +
      "Logging capabilities support:\n" +
      "- Identification of situations that may present a risk (Article 79) or substantial modification\n" +
      "- Post-market monitoring (Article 72)\n" +
      "- Monitoring of system operation by deployers (Article 26)"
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

    const lines = ["Observed runtime metrics (from traces):\n"];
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
      `Risk-related events observed in period: ${riskEvents.length}\n\n` +
      "Runtime traces contribute to continuous risk monitoring. " +
      "A complete Article 9 risk management system description must include:\n" +
      "- Known and reasonably foreseeable risks to health, safety and fundamental rights\n" +
      "- Risk estimation and evaluation\n" +
      "- Risk management measures and residual risk\n" +
      "- Testing and validation under real-world conditions\n" +
      "- Iterative update of the risk management system"
    );
  }

  private sectionChanges(events: TraceEvent[]): string {
    const updates = events.filter((e) => e.category === "model_update");
    const versions = Array.from(
      new Set(events.map((e) => e.model_version).filter((v): v is string => Boolean(v)))
    ).sort();

    return (
      `Lifecycle / update events recorded: ${updates.length}\n` +
      `Versions observed: ${versions.join(", ") || "N/A"}\n\n` +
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
    for (const k of Array.from(allM.keys()).sort()) {
      const vs = allM.get(k)!;
      result[k] = {
        count: vs.length,
        mean: Number((vs.reduce((a, b) => a + b, 0) / vs.length).toFixed(6)),
        min: Math.min(...vs),
        max: Math.max(...vs),
      };
    }
    return result;
  }
}
