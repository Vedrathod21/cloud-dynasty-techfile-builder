/**
 * Canonical serialization, full SHA-256 hashing, tamper-evident hash chain,
 * and evidence packet integrity verification.
 *
 * Note: Cryptographic hashes verify byte/content *integrity* (that records
 * have not changed since digest generation). They do NOT by themselves prove
 * legal *authenticity* or signer identity without a detached digital signature.
 */

import crypto from "node:crypto";
import type { EvidenceItem, EvidencePacket, TechnicalFile, TraceEvent } from "./models";

/**
 * Recursively sort object keys so JSON serialization is deterministic across
 * nested objects (unlike JSON.stringify(obj, Object.keys(obj).sort()) which
 * silently drops nested keys!).
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return JSON.stringify(null);
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs = keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function computeEventHash(event: Omit<TraceEvent, "event_hash">): string {
  const canonicalPayload = canonicalJson({
    event_id: event.event_id,
    timestamp: event.timestamp,
    timestamp_status: event.timestamp_status ?? "valid",
    source: event.source,
    category: event.category,
    severity: event.severity,
    message: event.message,
    model_version: event.model_version ?? null,
    user_id: event.user_id ?? null,
    session_id: event.session_id ?? null,
    input_hash: event.input_hash ?? null,
    output_hash: event.output_hash ?? null,
    decision: event.decision ?? null,
    human_action: event.human_action ?? null,
    risk_flag: event.risk_flag ?? null,
    metrics: event.metrics,
    tags: event.tags,
  });
  return sha256Hex(canonicalPayload);
}

export function computeEvidenceItemHash(
  item: Pick<EvidenceItem, "category" | "articles" | "annex_sections" | "details" | "source_events">
): string {
  return sha256Hex(
    canonicalJson({
      category: item.category,
      articles: [...item.articles].sort(),
      annex_sections: [...item.annex_sections].sort(),
      details: item.details,
      source_events: item.source_events,
    })
  );
}

export interface HashChainEntry {
  index: number;
  item_id: string;
  content_hash: string;
  previous_hash: string;
  chain_hash: string;
}

export const GENESIS_HASH = "0".repeat(64);

export function buildHashChain(items: EvidenceItem[]): {
  chain: HashChainEntry[];
  root_hash: string;
} {
  const chain: HashChainEntry[] = [];
  let prev = GENESIS_HASH;

  items.forEach((item, index) => {
    const contentHash = item.integrity_hash ?? computeEvidenceItemHash(item);
    const chainHash = sha256Hex(
      canonicalJson({
        index,
        item_id: item.item_id,
        content_hash: contentHash,
        previous_hash: prev,
      })
    );
    chain.push({
      index,
      item_id: item.item_id,
      content_hash: contentHash,
      previous_hash: prev,
      chain_hash: chainHash,
    });
    prev = chainHash;
  });

  return {
    chain,
    root_hash: prev,
  };
}

export function verifyEvidencePacket(
  packet: EvidencePacket,
  options?: { allowLegacyWithoutChain?: boolean }
): {
  valid: boolean;
  strict_mode: boolean;
  checked_items: number;
  item_results: Array<{
    item_id: string;
    stored_hash: string | null;
    computed_hash: string;
    matches: boolean;
  }>;
  chain_present: boolean;
  root_hash_present: boolean;
  chain_valid: boolean;
  root_hash_matches: boolean;
  computed_root_hash: string;
  stored_root_hash: string | null;
  warnings: string[];
  authenticity_notice: string;
} {
  const strictMode = !options?.allowLegacyWithoutChain;
  const warnings: string[] = [];

  const itemResults = packet.items.map((item) => {
    const computed = computeEvidenceItemHash(item);
    const stored = item.integrity_hash ?? null;
    return {
      item_id: item.item_id,
      stored_hash: stored,
      computed_hash: computed,
      matches: stored === computed,
    };
  });

  const { chain, root_hash: computedRoot } = buildHashChain(packet.items);
  const storedChain = Array.isArray(packet.hash_chain) ? packet.hash_chain : [];
  const chainPresent = storedChain.length > 0;
  let chainValid = chainPresent && storedChain.length === chain.length;
  if (chainValid) {
    for (let i = 0; i < chain.length; i += 1) {
      if (
        storedChain[i].item_id !== chain[i].item_id ||
        storedChain[i].previous_hash !== chain[i].previous_hash ||
        storedChain[i].content_hash !== chain[i].content_hash ||
        storedChain[i].chain_hash !== chain[i].chain_hash
      ) {
        chainValid = false;
        break;
      }
    }
  } else if (!chainPresent) {
    if (packet.items.length === 0) {
      chainValid = true;
    } else if (strictMode) {
      chainValid = false;
      warnings.push("Missing hash_chain on non-empty evidence packet (rejected in strict mode).");
    } else {
      chainValid = true;
      warnings.push("Legacy packet has no hash_chain; only item digests were checked.");
    }
  } else {
    warnings.push(
      `hash_chain length (${storedChain.length}) does not match item count (${chain.length}).`
    );
  }

  const storedRoot =
    typeof packet.manifest_root_hash === "string" && packet.manifest_root_hash.length > 0
      ? packet.manifest_root_hash
      : null;
  const rootPresent = storedRoot !== null;
  let rootMatches = rootPresent && storedRoot === computedRoot;
  if (!rootPresent) {
    if (strictMode) {
      rootMatches = false;
      warnings.push("Missing manifest_root_hash (rejected in strict mode).");
    } else {
      rootMatches = true;
      warnings.push("Legacy packet has no manifest_root_hash.");
    }
  } else if (!rootMatches) {
    warnings.push("manifest_root_hash does not match computed hash-chain root.");
  }

  const allItemsMatch = itemResults.every((r) => r.matches);
  if (!allItemsMatch) {
    warnings.push("One or more evidence item SHA-256 digests do not match recomputed contents.");
  }

  return {
    valid: allItemsMatch && chainValid && rootMatches,
    strict_mode: strictMode,
    checked_items: itemResults.length,
    item_results: itemResults,
    chain_present: chainPresent,
    root_hash_present: rootPresent,
    chain_valid: chainValid,
    root_hash_matches: rootMatches,
    computed_root_hash: computedRoot,
    stored_root_hash: storedRoot,
    warnings,
    authenticity_notice:
      "Integrity verification confirms whether packet contents match recorded SHA-256 digests and chain links. " +
      "It does not prove legal authenticity or issuer identity without an external digital signature / PKI certificate.",
  };
}

export function computeTechnicalFileManifestHash(tf: TechnicalFile): string {
  return sha256Hex(
    canonicalJson({
      file_id: tf.file_id,
      system_name: tf.system_name,
      system_version: tf.system_version,
      provider: tf.provider,
      intended_purpose: tf.intended_purpose,
      packet_root: tf.evidence_packet?.manifest_root_hash ?? null,
      sections: tf.sections.map((s) => ({
        section_id: s.section_id,
        completeness: s.completeness,
        content_hash: sha256Hex(s.content),
        reviewer_notes_hash: s.reviewer_notes ? sha256Hex(s.reviewer_notes) : null,
      })),
    })
  );
}
