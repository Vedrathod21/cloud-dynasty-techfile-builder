import express from "express";
import { diffRulePacks, validateRulePack } from "../techfile/rulePacks";
import { compareBatchSnapshots, extractSnapshotFromTechnicalFile } from "../techfile/drift";
import { validateTechnicalFilePayload } from "../techfile/validation";
import type { TechnicalFile } from "../techfile/models";

export function registerGovernanceRoutes(router: express.Router): void {
  router.post("/rule-packs/validate", (req, res) => {
    const validated = validateRulePack(req.body?.rulePack ?? req.body);
    if (!validated.ok) {
      res.status(400).json({ valid: false, error: validated.error });
      return;
    }
    res.json({
      valid: true,
      pack: validated.pack,
      rule_count: validated.pack.rules.length,
    });
  });

  router.post("/rule-packs/diff", (req, res) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const baseCheck = validateRulePack(b.base);
    if (!baseCheck.ok) {
      res.status(400).json({ error: `Invalid base rule pack: ${baseCheck.error}` });
      return;
    }
    const nextCheck = validateRulePack(b.next);
    if (!nextCheck.ok) {
      res.status(400).json({ error: `Invalid next rule pack: ${nextCheck.error}` });
      return;
    }
    res.json(diffRulePacks(baseCheck.pack, nextCheck.pack));
  });

  router.post("/drift/compare", (req, res) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    if (!validateTechnicalFilePayload(b.baseline) || !validateTechnicalFilePayload(b.candidate)) {
      res.status(400).json({
        error: "Provide valid baseline and candidate TechnicalFile payloads.",
      });
      return;
    }
    const baseSnap = extractSnapshotFromTechnicalFile(b.baseline as unknown as TechnicalFile);
    const candSnap = extractSnapshotFromTechnicalFile(b.candidate as unknown as TechnicalFile);
    res.json(compareBatchSnapshots(baseSnap, candSnap));
  });
}
