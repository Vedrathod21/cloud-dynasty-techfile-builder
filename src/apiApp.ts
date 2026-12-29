import express from "express";
import {
  createDefaultRateLimitStore,
  createDistributedRateLimiter,
} from "./techfile/rateLimiter";
import { createRouteContext } from "./routes/context";
import { createApiRouter } from "./routes/index";

export const APP_VERSION = "2.1.0";

export interface CreateApiAppOptions {
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
}

function parseTrustProxySetting(): boolean | number {
  const raw = process.env.TRUST_PROXY;
  if (!raw || raw.trim() === "") return 1;
  if (raw === "true") return true;
  if (raw === "false") return false;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : 1;
}

/**
 * Creates the Express 5 API application without Vite or static SPA middleware.
 * Shared by both local/Node server (`server.ts`) and Vercel serverless (`api/index.ts`).
 */
export function createApiApp(options: CreateApiAppOptions = {}): express.Express {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", parseTrustProxySetting());

  // Parse JSON for all routes except raw streaming trace uploads (/ingest-stream)
  // Capture exact raw body bytes for HMAC-SHA256 webhook verification.
  const jsonParser = express.json({
    limit: "12mb",
    verify: (req, _res, buf) => {
      (req as express.Request & { rawBody?: string }).rawBody = buf.toString("utf-8");
    },
  });
  app.use((req, res, next) => {
    if (req.path.endsWith("/ingest-stream")) {
      next();
      return;
    }
    jsonParser(req, res, next);
  });

  const {
    store: rateLimitStore,
    configuredMode: rateLimitConfiguredMode,
    warning: rateLimitWarning,
  } = createDefaultRateLimitStore();

  const apiLimiter = createDistributedRateLimiter(
    rateLimitStore,
    options.rateLimitMax ?? 120,
    options.rateLimitWindowMs ?? 60_000
  );

  const ctx = createRouteContext({
    appVersion: APP_VERSION,
    rateLimitStore,
    rateLimitConfiguredMode,
    rateLimitWarning,
  });

  // Shared router mounted at both /api/v1 (versioned) and /api (backward-compatible alias)
  const apiRouter = createApiRouter(ctx, apiLimiter);
  app.use("/api/v1", apiRouter);
  app.use("/api", apiRouter);

  app.use(
    (
      err: unknown,
      _req: express.Request,
      res: express.Response,
      _next: express.NextFunction
    ) => {
      const statusObj = err as { status?: number; statusCode?: number; type?: string } | null;
      const rawStatus =
        typeof statusObj?.status === "number"
          ? statusObj.status
          : typeof statusObj?.statusCode === "number"
          ? statusObj.statusCode
          : 500;
      const status = rawStatus >= 400 && rawStatus < 600 ? rawStatus : 500;
      if (status >= 500) {
        console.error("[TECHFILE API ERROR]", err);
      }
      if (res.headersSent) return;
      if (statusObj?.type === "entity.parse.failed") {
        res.status(400).json({ error: "Invalid JSON request body." });
        return;
      }
      if (statusObj?.type === "entity.too.large" || status === 413) {
        res.status(413).json({ error: "Request payload exceeds maximum allowed size." });
        return;
      }
      res.status(status).json({ error: status >= 500 ? "Internal API error." : "Invalid request." });
    }
  );

  return app;
}
