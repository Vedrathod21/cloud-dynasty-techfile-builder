import type { FrameworkSummary, TraceEvent } from "../models";
import { mapIso42001 } from "./iso_42001";
import { mapIso23894 } from "./iso_23894";
import { mapNistAiRmf } from "./nist_ai_rmf";
import { mapGdpr } from "./gdpr";

export function evaluateAllFrameworks(events: TraceEvent[]): FrameworkSummary[] {
  return [
    mapIso42001(events),
    mapIso23894(events),
    mapNistAiRmf(events),
    mapGdpr(events),
  ];
}

export { mapIso42001, mapIso23894, mapNistAiRmf, mapGdpr };
