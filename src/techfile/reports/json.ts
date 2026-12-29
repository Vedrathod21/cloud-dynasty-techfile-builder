/**
 * Structured JSON technical file export builder.
 */

import type { RiskItem, TechnicalFile } from "../models";

export function buildJson(
  tf: TechnicalFile,
  risks: RiskItem[],
  oversightNotes: Record<string, string>
): string {
  return JSON.stringify(
    {
      ...tf,
      ...(risks.length > 0 ? { risk_register: risks } : {}),
      ...(Object.keys(oversightNotes).length > 0 ? { oversight_notes: oversightNotes } : {}),
    },
    null,
    2
  );
}
