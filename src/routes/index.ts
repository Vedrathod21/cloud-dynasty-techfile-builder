import express from "express";
import type { RouteContext } from "./context";
import { registerSystemRoutes } from "./system";
import { registerIngestionRoutes } from "./ingestion";
import { registerCryptoRoutes } from "./crypto";
import { registerExportRoutes } from "./exports";
import { registerGovernanceRoutes } from "./governance";
import { registerEnterpriseRoutes } from "./enterprise";

export function createApiRouter(
  ctx: RouteContext,
  apiLimiter: express.RequestHandler
): express.Router {
  const apiRouter = express.Router();
  apiRouter.use(apiLimiter);

  registerSystemRoutes(apiRouter, ctx);
  registerIngestionRoutes(apiRouter, ctx);
  registerCryptoRoutes(apiRouter, ctx);
  registerExportRoutes(apiRouter, ctx);
  registerGovernanceRoutes(apiRouter);
  registerEnterpriseRoutes(apiRouter, ctx);

  apiRouter.use((_req, res) => {
    res.status(404).json({ error: "API endpoint not found." });
  });

  return apiRouter;
}
