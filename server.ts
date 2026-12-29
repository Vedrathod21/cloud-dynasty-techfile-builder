import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { APP_VERSION, createApiApp, type CreateApiAppOptions } from "./src/apiApp";

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";

export interface CreateAppOptions extends CreateApiAppOptions {
  isProduction?: boolean;
}

export async function createApp(options: CreateAppOptions = {}) {
  const isProduction = options.isProduction ?? process.env.NODE_ENV === "production";
  const app = createApiApp({
    rateLimitMax: options.rateLimitMax,
    rateLimitWindowMs: options.rateLimitWindowMs,
  });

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
