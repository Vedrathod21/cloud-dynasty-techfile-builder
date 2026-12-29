/**
 * Custom Regulatory Rule Packs — strict schema validation, ReDoS-safe keyword
 * evaluation, and rule-version diffing (pure TS, browser- and Node-safe).
 */

import type { TraceEvent } from "./models";

export const RULE_PACK_SCHEMA = "techfile_builder_rule_pack_v1";
export const MAX_RULES_PER_PACK = 200;
export const MAX_KEYWORDS_PER_RULE = 30;
export const MAX_MATCHED_IDS_PER_RULE = 25;

export type CustomRuleSeverity = "low" | "medium" | "high" | "critical";

export interface CustomRuleDefinition {
  rule_id: string;
  title: string;
  article_ref: string;
  annex_section?: string;
  severity: CustomRuleSeverity;
  categories?: string[];
  keywords?: string[];
  description?: string;
}

export interface CustomRulePack {
  schema?: string;
  pack_id: string;
  name: string;
  version: string;
  description?: string;
  rules: CustomRuleDefinition[];
}

export interface RulePackDiffEntry {
  rule_id: string;
  changes: string[];
  before: CustomRuleDefinition;
  after: CustomRuleDefinition;
}

export interface RulePackDiffResult {
  base_pack: { pack_id: string; name: string; version: string; rule_count: number };
  next_pack: { pack_id: string; name: string; version: string; rule_count: number };
  added: CustomRuleDefinition[];
  removed: CustomRuleDefinition[];
  modified: RulePackDiffEntry[];
  unchanged_count: number;
  summary: string;
}

export interface CustomRuleMatchResult {
  rule_id: string;
  title: string;
  article_ref: string;
  annex_section: string;
  severity: CustomRuleSeverity;
  matched_count: number;
  sample_event_ids: string[];
  provenance: "custom_rule_pack";
}

export interface CustomRuleEvaluationReport {
  pack_id: string;
  name: string;
  version: string;
  total_events_evaluated: number;
  total_rule_hits: number;
  results: CustomRuleMatchResult[];
  notice: string;
}

const VALID_SEVERITIES = new Set<CustomRuleSeverity>(["low", "medium", "high", "critical"]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function cleanStringList(raw: unknown, maxItems: number, maxLen: number): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim().slice(0, maxLen);
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
    if (out.length >= maxItems) break;
  }
  return out;
}

export function validateRulePack(
  input: unknown
): { ok: true; pack: CustomRulePack } | { ok: false; error: string } {
  if (!isPlainObject(input)) {
    return { ok: false, error: "Rule pack must be a JSON object." };
  }

  const packId =
    typeof input.pack_id === "string" && input.pack_id.trim()
      ? input.pack_id.trim().slice(0, 64)
      : "";
  const name =
    typeof input.name === "string" && input.name.trim() ? input.name.trim().slice(0, 140) : "";
  const version =
    typeof input.version === "string" && input.version.trim()
      ? input.version.trim().slice(0, 32)
      : "";

  if (!packId || !name || !version) {
    return { ok: false, error: "Rule pack requires non-empty pack_id, name, and version strings." };
  }

  if (!Array.isArray(input.rules) || input.rules.length === 0) {
    return { ok: false, error: "Rule pack must include a non-empty rules array." };
  }
  if (input.rules.length > MAX_RULES_PER_PACK) {
    return {
      ok: false,
      error: `Rule pack exceeds maximum limit of ${MAX_RULES_PER_PACK} rules.`,
    };
  }

  const seenIds = new Set<string>();
  const rules: CustomRuleDefinition[] = [];

  for (let i = 0; i < input.rules.length; i += 1) {
    const raw = input.rules[i];
    if (!isPlainObject(raw)) {
      return { ok: false, error: `Rule at index ${i} must be an object.` };
    }
    const ruleId = typeof raw.rule_id === "string" ? raw.rule_id.trim().slice(0, 64) : "";
    const title = typeof raw.title === "string" ? raw.title.trim().slice(0, 160) : "";
    const articleRef =
      typeof raw.article_ref === "string" ? raw.article_ref.trim().slice(0, 120) : "";
    const severityRaw = typeof raw.severity === "string" ? raw.severity.trim().toLowerCase() : "";

    if (!ruleId || !title || !articleRef) {
      return {
        ok: false,
        error: `Rule at index ${i} requires non-empty rule_id, title, and article_ref.`,
      };
    }
    if (seenIds.has(ruleId)) {
      return { ok: false, error: `Duplicate rule_id "${ruleId}" in rule pack.` };
    }
    seenIds.add(ruleId);

    if (!VALID_SEVERITIES.has(severityRaw as CustomRuleSeverity)) {
      return {
        ok: false,
        error: `Rule "${ruleId}" has invalid severity "${severityRaw}". Use low, medium, high, or critical.`,
      };
    }

    const categories = cleanStringList(raw.categories, MAX_KEYWORDS_PER_RULE, 64);
    const keywords = cleanStringList(raw.keywords, MAX_KEYWORDS_PER_RULE, 80);

    if (categories.length === 0 && keywords.length === 0) {
      return {
        ok: false,
        error: `Rule "${ruleId}" must define at least one category or keyword matcher.`,
      };
    }

    rules.push({
      rule_id: ruleId,
      title,
      article_ref: articleRef,
      ...(typeof raw.annex_section === "string" && raw.annex_section.trim()
        ? { annex_section: raw.annex_section.trim().slice(0, 120) }
        : {}),
      severity: severityRaw as CustomRuleSeverity,
      ...(categories.length > 0 ? { categories } : {}),
      ...(keywords.length > 0 ? { keywords } : {}),
      ...(typeof raw.description === "string" && raw.description.trim()
        ? { description: raw.description.trim().slice(0, 500) }
        : {}),
    });
  }

  return {
    ok: true,
    pack: {
      schema: RULE_PACK_SCHEMA,
      pack_id: packId,
      name,
      version,
      ...(typeof input.description === "string" && input.description.trim()
        ? { description: input.description.trim().slice(0, 500) }
        : {}),
      rules,
    },
  };
}

function normalizedListKey(items?: string[]): string {
  return [...(items ?? [])]
    .map((s) => s.toLowerCase())
    .sort()
    .join("|");
}

export function diffRulePacks(base: CustomRulePack, next: CustomRulePack): RulePackDiffResult {
  const baseMap = new Map(base.rules.map((r) => [r.rule_id, r]));
  const nextMap = new Map(next.rules.map((r) => [r.rule_id, r]));

  const added: CustomRuleDefinition[] = [];
  const removed: CustomRuleDefinition[] = [];
  const modified: RulePackDiffEntry[] = [];
  let unchanged = 0;

  for (const r of next.rules) {
    if (!baseMap.has(r.rule_id)) {
      added.push(r);
    }
  }
  for (const b of base.rules) {
    const n = nextMap.get(b.rule_id);
    if (!n) {
      removed.push(b);
      continue;
    }
    const changes: string[] = [];
    if (b.title !== n.title) changes.push("title");
    if (b.article_ref !== n.article_ref) changes.push("article_ref");
    if ((b.annex_section ?? "") !== (n.annex_section ?? "")) changes.push("annex_section");
    if (b.severity !== n.severity) changes.push("severity");
    if ((b.description ?? "") !== (n.description ?? "")) changes.push("description");
    if (normalizedListKey(b.categories) !== normalizedListKey(n.categories)) {
      changes.push("categories");
    }
    if (normalizedListKey(b.keywords) !== normalizedListKey(n.keywords)) {
      changes.push("keywords");
    }

    if (changes.length > 0) {
      modified.push({ rule_id: b.rule_id, changes, before: b, after: n });
    } else {
      unchanged += 1;
    }
  }

  return {
    base_pack: {
      pack_id: base.pack_id,
      name: base.name,
      version: base.version,
      rule_count: base.rules.length,
    },
    next_pack: {
      pack_id: next.pack_id,
      name: next.name,
      version: next.version,
      rule_count: next.rules.length,
    },
    added,
    removed,
    modified,
    unchanged_count: unchanged,
    summary: `+${added.length} added, -${removed.length} removed, ~${modified.length} modified, ${unchanged} unchanged`,
  };
}

/**
 * Evaluates a validated custom rule pack against runtime trace events using
 * safe case-insensitive exact category and substring keyword checks (no regex).
 */
export function evaluateCustomRulePack(
  events: TraceEvent[],
  pack: CustomRulePack
): CustomRuleEvaluationReport {
  let totalRuleHits = 0;
  const results: CustomRuleMatchResult[] = pack.rules.map((rule) => {
    const catSet = new Set((rule.categories ?? []).map((c) => c.toLowerCase()));
    const keywords = (rule.keywords ?? []).map((k) => k.toLowerCase());
    const matchedIds: string[] = [];
    let matchedCount = 0;

    for (const evt of events) {
      const catHit = catSet.size > 0 && catSet.has(String(evt.category).toLowerCase());
      let kwHit = false;
      if (!catHit && keywords.length > 0) {
        const haystack = `${evt.message} ${evt.tags.join(" ")} ${evt.decision ?? ""} ${evt.human_action ?? ""}`.toLowerCase();
        kwHit = keywords.some((kw) => haystack.includes(kw));
      }
      if (catHit || kwHit) {
        matchedCount += 1;
        if (matchedIds.length < MAX_MATCHED_IDS_PER_RULE) {
          matchedIds.push(evt.event_id);
        }
      }
    }

    totalRuleHits += matchedCount;
    return {
      rule_id: rule.rule_id,
      title: rule.title,
      article_ref: rule.article_ref,
      annex_section: rule.annex_section ?? "unspecified",
      severity: rule.severity,
      matched_count: matchedCount,
      sample_event_ids: matchedIds,
      provenance: "custom_rule_pack",
    };
  });

  return {
    pack_id: pack.pack_id,
    name: pack.name,
    version: pack.version,
    total_events_evaluated: events.length,
    total_rule_hits: totalRuleHits,
    results,
    notice:
      "Evaluated using user-supplied custom rule pack (non-authoritative keyword/category matching). Does not replace built-in EU AI Act mapping or legal review.",
  };
}
