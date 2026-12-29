import { useCallback, useEffect, useMemo, useState } from "react";
import type {
  AIActMapping,
  AnalyticsSummary,
  ArticleCoverageRow,
  FrameworkSummary,
  IngestionReport,
  OversightActionStatus,
  OversightDecisionRecord,
  PolicyRuleDescriptor,
  RiskItem,
  RiskSeverityLevel,
  TechnicalFile,
  TechnicalFileSection,
  TraceEvent,
} from "../../../src/techfile/models";
import type { DetachedSignatureEnvelope } from "../../../src/techfile/signing";
import { SAMPLE_TRACES_JSONL } from "../../../src/techfile/sampleData";
import { EXTRA_PRESETS, type TracePreset } from "../presets";
import { buildLiveMarkdownPreview } from "../markdownPreview";

export interface AnalyticsThresholds {
  maxErrorRate: number;
  maxLatencyMs: number;
  minConfidence: number;
  maxRiskFlags: number;
}

export interface GenerateResponse {
  technicalFile: TechnicalFile;
  events: TraceEvent[];
  mappings: AIActMapping[];
  articleCoverage: ArticleCoverageRow[];
  policyRules: PolicyRuleDescriptor[];
  ingestionReport: IngestionReport;
  frameworks: FrameworkSummary[];
  risks: RiskItem[];
  analytics: AnalyticsSummary;
  markdown: string;
}

export interface GenerateOverrides {
  tracesText?: string;
  systemName?: string;
  systemVersion?: string;
  provider?: string;
  intendedPurpose?: string;
  redactIdentifiers?: boolean;
  formatHint?: string;
  sourceName?: string;
  thresholds?: AnalyticsThresholds;
  switchToOverview?: boolean;
  preserveWorkspace?: {
    technicalFile: TechnicalFile | null;
    risks: RiskItem[];
    signatureEnvelope: DetachedSignatureEnvelope | null;
  };
}

function severityFromScore(score: number): RiskSeverityLevel {
  if (score >= 16) return "critical";
  if (score >= 10) return "high";
  if (score >= 5) return "medium";
  return "low";
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

interface UseTracePipelineOptions {
  onNotice: (message: string) => void;
  onError: (message: string | null) => void;
  onSwitchToOverview: () => void;
}

export function useTracePipeline({
  onNotice,
  onError,
  onSwitchToOverview,
}: UseTracePipelineOptions) {
  const [systemName, setSystemName] = useState("Demo High-Risk AI System");
  const [systemVersion, setSystemVersion] = useState("1.0.0");
  const [provider, setProvider] = useState("Cloud Dynasty Labs");
  const [intendedPurpose, setIntendedPurpose] = useState(
    "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support."
  );
  const [tracesText, setTracesText] = useState("");
  const [formatHint, setFormatHint] = useState("");
  const [redactIdentifiers, setRedactIdentifiers] = useState(true);
  const [defaultPreset, setDefaultPreset] = useState<TracePreset | null>(null);
  const [activePresetId, setActivePresetId] = useState("default-sample");

  const [result, setResult] = useState<GenerateResponse | null>(null);
  const [oversightNotes, setOversightNotes] = useState<Record<string, string>>({});
  const [oversightDecisions, setOversightDecisions] = useState<
    Record<string, OversightDecisionRecord>
  >({});
  const [signatureEnvelope, setSignatureEnvelope] = useState<DetachedSignatureEnvelope | null>(
    null
  );
  const [thresholds, setThresholds] = useState<AnalyticsThresholds>({
    maxErrorRate: 5,
    maxLatencyMs: 2000,
    minConfidence: 0.75,
    maxRiskFlags: 2,
  });
  const [loading, setLoading] = useState(false);

  const presets = useMemo(
    () => (defaultPreset ? [defaultPreset, ...EXTRA_PRESETS] : EXTRA_PRESETS),
    [defaultPreset]
  );

  const runGenerate = useCallback(
    async (overrides?: GenerateOverrides) => {
      setLoading(true);
      onError(null);
      try {
        const payload = {
          tracesText: overrides?.tracesText ?? tracesText,
          systemName: overrides?.systemName ?? systemName,
          systemVersion: overrides?.systemVersion ?? systemVersion,
          provider: overrides?.provider ?? provider,
          intendedPurpose: overrides?.intendedPurpose ?? intendedPurpose,
          redactIdentifiers: overrides?.redactIdentifiers ?? redactIdentifiers,
          formatHint: overrides?.formatHint ?? (formatHint || undefined),
          sourceName: overrides?.sourceName ?? "web-input",
          thresholds: overrides?.thresholds ?? thresholds,
        };
        const res = await fetch("/api/v1/generate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!res.ok) {
          const body = await res.json().catch(() => null);
          throw new Error(body?.error || `Generation failed (${res.status})`);
        }
        const data: GenerateResponse = await res.json();
        if (overrides?.preserveWorkspace) {
          setResult({
            ...data,
            technicalFile: overrides.preserveWorkspace.technicalFile ?? data.technicalFile,
            risks:
              overrides.preserveWorkspace.risks.length > 0
                ? overrides.preserveWorkspace.risks
                : data.risks,
          });
          setSignatureEnvelope(overrides.preserveWorkspace.signatureEnvelope);
        } else {
          setResult(data);
          setSignatureEnvelope(null);
        }
        if (overrides?.switchToOverview) {
          onSwitchToOverview();
        }
      } catch (err) {
        onError(err instanceof Error ? err.message : "Failed to generate technical file");
      } finally {
        setLoading(false);
      }
    },
    [
      formatHint,
      intendedPurpose,
      onError,
      onSwitchToOverview,
      provider,
      redactIdentifiers,
      systemName,
      systemVersion,
      thresholds,
      tracesText,
    ]
  );

  useEffect(() => {
    (async () => {
      let preset: TracePreset = {
        id: "default-sample",
        label: "Default Sample Traces",
        systemName: "Demo High-Risk AI System",
        systemVersion: "1.0.0",
        provider: "Cloud Dynasty Labs",
        intendedPurpose:
          "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
        tracesText: SAMPLE_TRACES_JSONL,
      };
      try {
        const res = await fetch("/api/v1/sample");
        if (res.ok) {
          const data = await res.json();
          if (typeof data?.tracesText === "string" && data.tracesText.trim()) {
            preset = {
              id: "default-sample",
              label: "Default Sample Traces",
              systemName: data.defaults?.systemName ?? preset.systemName,
              systemVersion: data.defaults?.systemVersion ?? preset.systemVersion,
              provider: data.defaults?.provider ?? preset.provider,
              intendedPurpose: data.defaults?.intendedPurpose ?? preset.intendedPurpose,
              tracesText: data.tracesText,
            };
          }
        }
      } catch {
        // Gracefully fall back to bundled SAMPLE_TRACES_JSONL for offline/demo resilience
      }

      try {
        setDefaultPreset(preset);
        setSystemName(preset.systemName);
        setSystemVersion(preset.systemVersion);
        setProvider(preset.provider);
        setIntendedPurpose(preset.intendedPurpose);
        setTracesText(preset.tracesText);
        await runGenerate({
          tracesText: preset.tracesText,
          systemName: preset.systemName,
          systemVersion: preset.systemVersion,
          provider: preset.provider,
          intendedPurpose: preset.intendedPurpose,
          redactIdentifiers: true,
          sourceName: "sample_traces.jsonl",
        });
      } catch (err) {
        onError(err instanceof Error ? err.message : "Failed to initialize workspace");
      }
    })();
    // Intentionally run once on mount to seed initial workspace sample
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectPreset = async (presetId: string) => {
    const found = presets.find((p) => p.id === presetId);
    if (!found) return;
    setActivePresetId(found.id);
    setFormatHint("");
    setSystemName(found.systemName);
    setSystemVersion(found.systemVersion);
    setProvider(found.provider);
    setIntendedPurpose(found.intendedPurpose);
    setTracesText(found.tracesText);
    await runGenerate({
      tracesText: found.tracesText,
      systemName: found.systemName,
      systemVersion: found.systemVersion,
      provider: found.provider,
      intendedPurpose: found.intendedPurpose,
      formatHint: "",
      sourceName: `${found.id}.jsonl`,
    });
    onNotice(`Loaded ${found.label}`);
  };

  const handleUploadFile = async (file: File) => {
    const lowerName = file.name.toLowerCase();
    if (lowerName.endsWith(".zip")) {
      setLoading(true);
      onError(null);
      try {
        const buf = await file.arrayBuffer();
        const zipBase64 = arrayBufferToBase64(buf);
        const res = await fetch("/api/v1/ingest-zip", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            zipBase64,
            fileName: file.name,
            systemName,
            systemVersion,
            provider,
            intendedPurpose,
            redactIdentifiers,
          }),
        });
        if (!res.ok) {
          const body = await res.json().catch(() => null);
          throw new Error(body?.error || "Failed to ingest ZIP archive.");
        }
        const data: GenerateResponse = await res.json();
        setResult(data);
        setSignatureEnvelope(null);
        onNotice(`Ingested archive ${file.name} (${data.events.length} events)`);
      } catch (err) {
        onError(err instanceof Error ? err.message : "ZIP ingestion failed");
      } finally {
        setLoading(false);
      }
      return;
    }

    const isStreamCandidate =
      lowerName.endsWith(".ndjson") ||
      (file.size > 4 * 1024 * 1024 && (lowerName.endsWith(".jsonl") || lowerName.endsWith(".csv")));
    if (isStreamCandidate) {
      setLoading(true);
      onError(null);
      try {
        const streamFormat = lowerName.endsWith(".csv") ? "csv" : "jsonl";
        const params = new URLSearchParams({
          format: streamFormat,
          redact: String(redactIdentifiers),
          sourceName: file.name,
          systemName,
          systemVersion,
          provider,
          intendedPurpose,
        });
        const res = await fetch(`/api/v1/ingest-stream?${params.toString()}`, {
          method: "POST",
          headers: {
            "Content-Type": streamFormat === "csv" ? "text/csv" : "application/x-ndjson",
          },
          body: file,
        });
        if (!res.ok) {
          const body = await res.json().catch(() => null);
          throw new Error(body?.error || `Stream ingestion failed (${res.status})`);
        }
        const data: GenerateResponse & {
          stream_meta?: { bytes_read: number; truncated: boolean; format: string };
        } = await res.json();
        setResult(data);
        setSignatureEnvelope(null);
        setActivePresetId("default-sample");
        onNotice(
          `Stream-ingested ${file.name} (${data.events.length} events${
            data.stream_meta?.truncated ? ", truncated at limit" : ""
          })`
        );
      } catch (err) {
        onError(err instanceof Error ? err.message : "Streaming ingestion failed");
      } finally {
        setLoading(false);
      }
      return;
    }

    const text = await file.text();
    setTracesText(text);
    setActivePresetId("default-sample");
    await runGenerate({ tracesText: text, sourceName: file.name, formatHint: "" });
    onNotice(`Imported ${file.name}`);
  };

  const handleUpdateSection = (
    sectionId: string,
    updates: Partial<Pick<TechnicalFileSection, "reviewer_notes" | "addressed_gaps">>
  ) => {
    setResult((prev) => {
      if (!prev) return prev;
      const sections = prev.technicalFile.sections.map((s) =>
        s.section_id === sectionId
          ? { ...s, ...updates, last_updated: new Date().toISOString() }
          : s
      );
      return {
        ...prev,
        technicalFile: {
          ...prev.technicalFile,
          sections,
        },
      };
    });
  };

  const handleUpdateRisk = (riskId: string, updates: Partial<RiskItem>, note: string) => {
    setResult((prev) => {
      if (!prev) return prev;
      const risks = prev.risks.map((r) => {
        if (r.risk_id !== riskId) return r;
        const nextProb = updates.probability ?? r.probability;
        const nextImp = updates.impact ?? r.impact;
        const inherent = nextProb * nextImp;
        return {
          ...r,
          ...updates,
          inherent_score: inherent,
          severity: severityFromScore(inherent),
          history: [
            ...r.history.slice(-10),
            { timestamp: new Date().toISOString(), note },
          ],
        };
      });
      return { ...prev, risks };
    });
  };

  const handleAddRisk = (title: string, category: string, probability: number, impact: number) => {
    setResult((prev) => {
      if (!prev) return prev;
      const score = probability * impact;
      const newRisk: RiskItem = {
        risk_id: `RSK-${String(prev.risks.length + 1).padStart(3, "0")}`,
        title,
        category,
        source_event_ids: [],
        provenance: "manual",
        probability,
        impact,
        inherent_score: score,
        severity: severityFromScore(score),
        mitigation: "",
        residual_probability: null,
        residual_impact: null,
        residual_score: null,
        owner: "Unassigned",
        review_date: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10),
        status: "open",
        rationale: "Manually added risk entry by compliance/engineering reviewer.",
        history: [{ timestamp: new Date().toISOString(), note: "Created manually." }],
      };
      return { ...prev, risks: [newRisk, ...prev.risks] };
    });
    onNotice("Added risk item to register");
  };

  const handleRecordOversightDecision = (
    eventId: string,
    status: OversightActionStatus,
    operator: string,
    note: string
  ) => {
    const timestamp = new Date().toISOString();
    const cleanOperator = operator.trim() || "unassigned";
    const cleanNote = note.trim();
    setOversightDecisions((prev) => {
      const existing = prev[eventId];
      const history = [
        ...(existing?.history ?? []),
        { status, operator: cleanOperator, note: cleanNote, timestamp },
      ].slice(-25);
      return {
        ...prev,
        [eventId]: {
          event_id: eventId,
          status,
          operator: cleanOperator,
          note: cleanNote,
          updated_at: timestamp,
          history,
        },
      };
    });
    if (cleanNote) {
      setOversightNotes((prev) => ({ ...prev, [eventId]: cleanNote }));
    }
    onNotice(`Recorded ${status} decision for ${eventId}`);
  };

  const liveMarkdown = useMemo(
    () => (result ? buildLiveMarkdownPreview(result.technicalFile) : ""),
    [result]
  );

  return {
    systemName,
    setSystemName,
    systemVersion,
    setSystemVersion,
    provider,
    setProvider,
    intendedPurpose,
    setIntendedPurpose,
    tracesText,
    setTracesText,
    formatHint,
    setFormatHint,
    redactIdentifiers,
    setRedactIdentifiers,
    presets,
    activePresetId,
    result,
    setResult,
    oversightNotes,
    setOversightNotes,
    oversightDecisions,
    setOversightDecisions,
    signatureEnvelope,
    setSignatureEnvelope,
    thresholds,
    setThresholds,
    loading,
    liveMarkdown,
    runGenerate,
    handleSelectPreset,
    handleUploadFile,
    handleUpdateSection,
    handleUpdateRisk,
    handleAddRisk,
    handleRecordOversightDecision,
  };
}
