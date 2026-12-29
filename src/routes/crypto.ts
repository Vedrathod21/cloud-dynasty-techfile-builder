import express from "express";
import { verifyEvidencePacket } from "../techfile/integrity";
import {
  getActivePublicKeyInfo,
  verifyEvidenceManifestSignature,
  type DetachedSignatureEnvelope,
} from "../techfile/signing";
import { signEvidenceManifestWithProvider } from "../techfile/kms";
import { validateEvidencePacketPayload } from "../techfile/validation";
import type { EvidencePacket } from "../techfile/models";
import type { RouteContext } from "./context";

export function registerCryptoRoutes(router: express.Router, ctx: RouteContext): void {
  router.get("/signing/public-key", (_req, res) => {
    res.json(getActivePublicKeyInfo());
  });

  router.post("/verify", (req, res) => {
    try {
      const b = (req.body ?? {}) as Record<string, unknown>;
      let packet: EvidencePacket | undefined;

      if (b.evidencePacket !== undefined) {
        const checked = validateEvidencePacketPayload(b.evidencePacket);
        if (!checked.ok) {
          res.status(checked.status).json({ error: checked.error });
          return;
        }
        packet = checked.packet;
      } else if (typeof b.fileId === "string") {
        packet = ctx.generatedFiles.get(b.fileId)?.evidence_packet ?? undefined;
      }

      if (!packet) {
        res
          .status(400)
          .json({ error: "Provide a valid evidencePacket object or stored fileId." });
        return;
      }

      const allowLegacyWithoutChain = b.allowLegacyWithoutChain === true;
      res.json(verifyEvidencePacket(packet, { allowLegacyWithoutChain }));
    } catch {
      res.status(400).json({ error: "Failed to verify evidence packet integrity." });
    }
  });

  router.post("/sign", async (req, res) => {
    try {
      const b = (req.body ?? {}) as Record<string, unknown>;
      let packet: EvidencePacket | undefined;

      if (b.evidencePacket !== undefined) {
        const checked = validateEvidencePacketPayload(b.evidencePacket);
        if (!checked.ok) {
          res.status(checked.status).json({ error: checked.error });
          return;
        }
        packet = checked.packet;
      } else if (typeof b.fileId === "string") {
        packet = ctx.generatedFiles.get(b.fileId)?.evidence_packet ?? undefined;
      }

      if (!packet) {
        res
          .status(400)
          .json({ error: "Provide a valid evidencePacket object or stored fileId to sign." });
        return;
      }

      const envelope = await signEvidenceManifestWithProvider(packet);
      res.json(envelope);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to sign evidence packet manifest.";
      const status =
        /Invalid GCP KMS|Invalid AWS KMS|configured without|Google service account/i.test(msg)
          ? 503
          : /External KMS|GCP Cloud KMS|AWS KMS|Google OAuth|GCE metadata/i.test(msg)
          ? 502
          : 500;
      res.status(status).json({ error: msg });
    }
  });

  router.post("/verify-signature", (req, res) => {
    try {
      const b = (req.body ?? {}) as Record<string, unknown>;
      const checked = validateEvidencePacketPayload(b.evidencePacket);
      if (!checked.ok) {
        res.status(checked.status).json({ error: checked.error });
        return;
      }
      const envelope = b.signatureEnvelope as DetachedSignatureEnvelope | undefined;

      if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
        res
          .status(400)
          .json({ error: "Provide both evidencePacket and signatureEnvelope objects." });
        return;
      }

      res.json(verifyEvidenceManifestSignature(checked.packet, envelope));
    } catch {
      res.status(400).json({ error: "Failed to verify detached cryptographic signature." });
    }
  });
}
