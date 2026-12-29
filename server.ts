import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import {
  createDefaultRateLimitStore,
  createDistributedRateLimiter,
} from "./src/techfile/rateLimiter";
import { createRouteContext } from "./src/routes/context";
import { createApiRouter } from "./src/routes/index";

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const APP_VERSION = "2.1.0";

function parseTrustProxySetting(): boolean | number {
  const raw = process.env.TRUST_PROXY;
  if (!raw || raw.trim() === "") return 1;
  if (raw === "true") return true;
  if (raw === "false") return false;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : 1;
}

export interface CreateAppOptions {
  isProduction?: boolean;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
}

export async function createApp(options: CreateAppOptions = {}) {
  const isProduction = options.isProduction ?? process.env.NODE_ENV === "production";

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

  if (!isProduction) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.use((req, res) => {
      if (req.method === "GET" || req.method === "HEAD") {
        res.sendFile(path.join(distDir, "index.html"));
        return;
      }
      res.status(404).json({ error: "Not found." });
    });
  }

  return app;
}

async function startServer() {
  const app = await createApp();
  app.listen(PORT, HOST, () => {
    console.log(`TECHFILE BUILDER v${APP_VERSION} running on http://${HOST}:${PORT}`);
  });
}

const isMainEntry =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainEntry) {
  startServer().catch((err) => {
    console.error("Server failed to start:", err);
    process.exit(1);
  });
}
