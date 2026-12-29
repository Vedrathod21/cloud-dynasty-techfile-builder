import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { createApp } from "../server";

async function startEphemeralServer(
  handler: Parameters<typeof http.createServer>[0]
): Promise<{ base: string; close: () => Promise<void> }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    base: `http://127.0.0.1:${addr.port}`,
    close: async () => {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test("phaseh2: modularized Express routers preserve all /api/v1 and /api endpoints", async () => {
  const app = await createApp({ isProduction: true });
  const srv = await startEphemeralServer(app);

  try {
    const [healthV1, healthLegacy, openapiRes, frameworksRes, notFoundRes] = await Promise.all([
      fetch(`${srv.base}/api/v1/health`),
      fetch(`${srv.base}/api/health`),
      fetch(`${srv.base}/api/v1/openapi.json`),
      fetch(`${srv.base}/api/v1/frameworks`),
      fetch(`${srv.base}/api/v1/does-not-exist`),
    ]);

    assert.equal(healthV1.status, 200);
    assert.equal(healthLegacy.status, 200);
    const healthJson = await healthV1.json();
    assert.equal(healthJson.status, "ok");
    assert.equal(healthJson.version, "2.1.0");

    assert.equal(openapiRes.status, 200);
    const spec = await openapiRes.json();
    assert.equal(Object.keys(spec.paths ?? {}).length, 22);

    assert.equal(frameworksRes.status, 200);
    const fwJson = await frameworksRes.json();
    assert.equal(fwJson.frameworks.length, 4);

    assert.equal(notFoundRes.status, 404);
    const nfJson = await notFoundRes.json();
    assert.equal(nfJson.error, "API endpoint not found.");

    const sampleRaw = await fs.readFile("samples/sample_traces.jsonl", "utf-8");
    const genRes = await fetch(`${srv.base}/api/v1/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        tracesText: sampleRaw,
        systemName: "Phase H2 Modular Router Test",
        redactIdentifiers: true,
      }),
    });
    assert.equal(genRes.status, 200);
    const generated = await genRes.json();
    assert.ok(generated.technicalFile?.file_id);

    const exportMdRes = await fetch(`${srv.base}/api/v1/export/md`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fileId: generated.technicalFile.file_id }),
    });
    assert.equal(exportMdRes.status, 200);
    assert.match(exportMdRes.headers.get("content-type") ?? "", /text\/markdown/);
    assert.match(exportMdRes.headers.get("content-disposition") ?? "", /_technical_file\.md"/);
    const mdText = await exportMdRes.text();
    assert.ok(mdText.includes("Phase H2 Modular Router Test"));
  } finally {
    await srv.close();
  }
});

test("phaseh2: esbuild server bundle compiles cleanly and boots createApp()", async () => {
  const esbuildBin = path.resolve(process.cwd(), "node_modules/.bin/esbuild");
  const outFile = path.resolve(process.cwd(), "dist-server/server.mjs");

  execFileSync(
    esbuildBin,
    [
      "server.ts",
      "--bundle",
      "--platform=node",
      "--format=esm",
      "--packages=external",
      `--outfile=${outFile}`,
    ],
    { stdio: "pipe" }
  );

  const stat = await fs.stat(outFile);
  assert.ok(stat.size > 10_000, "Compiled server bundle should be non-trivial");

  const mod = await import(`${pathToFileURL(outFile).href}?t=${Date.now()}`);
  assert.equal(typeof mod.createApp, "function");

  const bundledApp = await mod.createApp({ isProduction: true });
  const srv = await startEphemeralServer(bundledApp);

  try {
    const res = await fetch(`${srv.base}/api/v1/health`);
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.status, "ok");
    assert.equal(json.version, "2.1.0");
  } finally {
    await srv.close();
  }
});
