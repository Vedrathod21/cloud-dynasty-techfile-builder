import fs from "node:fs/promises";
import path from "node:path";
import express from "express";
import { TraceParser } from "./src/techfile/parser";
import { AIActMapper } from "./src/techfile/mapper";
import { TechnicalFileGenerator } from "./src/techfile/generator";
import { ReportBuilder } from "./src/techfile/report";
import { TechnicalFile } from "./src/techfile/models";

const PORT = 3000;
const HOST = "0.0.0.0";

const generatedFiles = new Map<string, TechnicalFile>();

async function startServer() {
  const app = express();
  app.use(express.json({ limit: "10mb" }));

  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  app.get("/api/sample", async (_req, res) => {
    try {
      const samplePath = path.resolve(process.cwd(), "samples/sample_traces.jsonl");
      const content = await fs.readFile(samplePath, "utf-8");
      res.json({
        tracesText: content,
        defaults: {
          systemName: "Demo High-Risk AI System",
          systemVersion: "1.0.0",
          provider: "Cloud Dynasty Labs",
          intendedPurpose:
            "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
        },
      });
    } catch (err) {
      res.status(500).json({ error: "Failed to load sample traces", detail: String(err) });
    }
  });

  app.post("/api/generate", (req, res) => {
    try {
      const {
        tracesText = "",
        systemName = "Demo High-Risk AI System",
        systemVersion = "1.0.0",
        provider = "Cloud Dynasty Labs",
        intendedPurpose = "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support.",
      } = req.body ?? {};

      const parser = new TraceParser();
      const events = parser.parseText(String(tracesText), "web-input");
      const mapper = new AIActMapper();
      const mappings = mapper.mapBatch(events);

      const generator = new TechnicalFileGenerator(
        String(systemName || "Demo High-Risk AI System"),
        String(systemVersion || "1.0.0"),
        String(provider || "Cloud Dynasty Labs"),
        String(
          intendedPurpose ||
            "Demonstration of automated technical-file generation from runtime traces for EU AI Act compliance support."
        )
      );

      const technicalFile = generator.generate(events);
      generatedFiles.set(technicalFile.file_id, technicalFile);

      // Keep in-memory store bounded
      if (generatedFiles.size > 50) {
        const oldestKey = generatedFiles.keys().next().value;
        if (oldestKey) generatedFiles.delete(oldestKey);
      }

      const rb = new ReportBuilder(technicalFile);

      res.json({
        technicalFile,
        events,
        mappings,
        markdown: rb.toMarkdown(),
      });
    } catch (err) {
      res.status(500).json({ error: "Failed to generate technical file", detail: String(err) });
    }
  });

  app.post("/api/export/:format", async (req, res) => {
    try {
      const format = String(req.params.format || "").toLowerCase();
      let tf: TechnicalFile | undefined = req.body?.technicalFile;

      if (!tf && req.body?.fileId) {
        tf = generatedFiles.get(String(req.body.fileId));
      }

      if (!tf) {
        return res.status(400).json({ error: "Missing technicalFile payload or fileId" });
      }

      const rb = new ReportBuilder(tf);
      const baseName = `${tf.file_id}_technical_file`;

      if (format === "md") {
        const md = rb.toMarkdown();
        res.setHeader("Content-Type", "text/markdown; charset=utf-8");
        res.setHeader("Content-Disposition", `attachment; filename="${baseName}.md"`);
        return res.send(md);
      }

      if (format === "json") {
        const jsonStr = rb.toJson();
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.setHeader("Content-Disposition", `attachment; filename="${baseName}.json"`);
        return res.send(jsonStr);
      }

      if (format === "docx") {
        const buf = await rb.toDocxBuffer();
        res.setHeader(
          "Content-Type",
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
        res.setHeader("Content-Disposition", `attachment; filename="${baseName}.docx"`);
        return res.send(buf);
      }

      if (format === "pdf") {
        const buf = await rb.toPdfBuffer();
        res.setHeader("Content-Type", "application/pdf");
        res.setHeader("Content-Disposition", `attachment; filename="${baseName}.pdf"`);
        return res.send(buf);
      }

      return res.status(400).json({ error: `Unsupported format: ${format}` });
    } catch (err) {
      return res.status(500).json({ error: "Failed to export report", detail: String(err) });
    }
  });

  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`TECHFILE BUILDER running on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Server failed to start:", err);
  process.exit(1);
});
