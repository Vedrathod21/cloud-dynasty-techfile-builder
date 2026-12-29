/**
 * Node.js CLI for Cloud Dynasty TECHFILE BUILDER (v2.1.0).
 * Full headless CI/CD parity:
 *   generate (default)  Convert runtime traces (buffered, streamed, or ZIP) into audit packets
 *   verify              Verify SHA-256 hash chain + optional detached Ed25519 signature envelope
 *   keygen              Generate a fresh Ed25519 PEM keypair for org/CI secret storage
 *   openapi             Emit the OpenAPI 3.1.0 JSON specification
 *
 * Examples:
 *   npm run cli -- -i samples/sample_traces.jsonl -o output --format md,json,pdf,docx,csv,risks-csv,gaps-csv --sign
 *   npm run cli -- verify output/TF-XXXX_technical_file.json output/TF-XXXX_signature.json
 *   npm run cli -- keygen -o keys
 *   npm run cli -- openapi -o openapi.json
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { TraceParser } from "./parser";
import { ingestTraceStream } from "./streaming";
import { TechnicalFileGenerator } from "./generator";
import { buildInitialRiskRegister } from "./risk";
import { ReportBuilder } from "./report";
import { verifyEvidencePacket } from "./integrity";
import {
  generateEd25519KeyPairPem,
  verifyEvidenceManifestSignature,
  type DetachedSignatureEnvelope,
} from "./signing";
import { signEvidenceManifestWithProvider } from "./kms";
import { buildOpenApiSpec } from "./openapi";
import { sanitizeDownloadFilename } from "./validation";
import { diffRulePacks, validateRulePack } from "./rulePacks";
import { compareBatchSnapshots, extractSnapshotFromTechnicalFile } from "./drift";
import type { EvidencePacket, TechnicalFile } from "./models";

export interface CliArgs {
  command: "generate" | "verify" | "keygen" | "openapi" | "diff-rules" | "compare";
  positionals: string[];
  input: string;
  outputDir: string;
  formats: string[];
  systemName: string;
  systemVersion: string;
  provider: string;
  intendedPurpose: string;
  redact: boolean;
  sign: boolean;
  stream: boolean;
  allowLegacy: boolean;
  help: boolean;
}

const SUPPORTED_FORMATS = new Set([
  "md",
  "json",
  "docx",
  "pdf",
  "pdfa",
  "risk-pdf",
  "audit-pdf",
  "csv",
  "risks-csv",
  "gaps-csv",
]);

const KNOWN_COMMANDS = new Set(["generate", "verify", "keygen", "openapi", "diff-rules", "compare"]);

export function parseCliArgs(argv: string[]): CliArgs {
  let startIdx = 0;
  let command: CliArgs["command"] = "generate";
  if (argv[0] && KNOWN_COMMANDS.has(argv[0].toLowerCase())) {
    command = argv[0].toLowerCase() as CliArgs["command"];
    startIdx = 1;
  }

  const args: CliArgs = {
    command,
    positionals: [],
    input: "",
    outputDir: "output",
    formats: ["md", "json", "docx", "pdf"],
    systemName: "AI System Technical File",
    systemVersion: "1.0.0",
    provider: "Cloud Dynasty Labs",
    intendedPurpose:
      "Automated EU AI Act technical documentation draft generated from runtime traces.",
    redact: true,
    sign: false,
    stream: false,
    allowLegacy: false,
    help: false,
  };

  for (let i = startIdx; i < argv.length; i += 1) {
    const flag = argv[i];
    const next = argv[i + 1];
    switch (flag) {
      case "-h":
      case "--help":
        args.help = true;
        break;
      case "-i":
      case "--input":
        args.input = next ?? "";
        i += 1;
        break;
      case "-o":
      case "--output":
        args.outputDir = next ?? "output";
        i += 1;
        break;
      case "--format":
      case "-f":
        args.formats = (next ?? "")
          .split(",")
          .map((s) => s.trim().toLowerCase())
          .filter((s) => SUPPORTED_FORMATS.has(s));
        i += 1;
        break;
      case "--system":
        args.systemName = next ?? args.systemName;
        i += 1;
        break;
      case "--version":
        args.systemVersion = next ?? args.systemVersion;
        i += 1;
        break;
      case "--provider":
        args.provider = next ?? args.provider;
        i += 1;
        break;
      case "--purpose":
        args.intendedPurpose = next ?? args.intendedPurpose;
        i += 1;
        break;
      case "--no-redact":
        args.redact = false;
        break;
      case "--sign":
        args.sign = true;
        break;
      case "--stream":
        args.stream = true;
        break;
      case "--allow-legacy":
        args.allowLegacy = true;
        break;
      default:
        if (!flag.startsWith("-")) {
          args.positionals.push(flag);
        }
        break;
    }
  }

  return args;
}

function printHelp(): void {
  console.log(
    [
      "Cloud Dynasty TECHFILE BUILDER CLI (v2.1.0)",
      "",
      "Commands:",
      "  generate (default)  -i <trace-file> [-o output] [--format md,json,pdf,pdfa,risk-pdf,audit-pdf,docx,csv,risks-csv,gaps-csv]",
      "                      [--system NAME] [--version VER] [--provider ORG] [--purpose TEXT]",
      "                      [--no-redact] [--stream] [--sign]",
      "  verify              <technical_file.json> [signature.json] [--allow-legacy]",
      "                      Verify SHA-256 hash chain and optional detached Ed25519 signature",
      "  diff-rules          <base_pack.json> <next_pack.json>",
      "                      Validate and diff two custom regulatory rule pack JSON files",
      "  compare             <baseline_file.json> <candidate_file.json>",
      "                      Compare two technical file JSON exports for cross-batch drift",
      "  keygen              [-o keys-dir]",
      "                      Generate Ed25519 PEM keypair for TECHFILE_SIGNING_PRIVATE_KEY_PEM",
      "  openapi             [-o openapi.json]",
      "                      Write OpenAPI 3.1.0 specification JSON to file or stdout",
    ].join("\n")
  );
}

export async function runCli(argv: string[]): Promise<void> {
  const args = parseCliArgs(argv);
  if (args.help) {
    printHelp();
    return;
  }

  if (args.command === "openapi") {
    const specJson = JSON.stringify(buildOpenApiSpec(), null, 2);
    if (args.outputDir && argv.some((a) => a === "-o" || a === "--output")) {
      const target = path.resolve(process.cwd(), args.outputDir);
      await fsp.mkdir(path.dirname(target), { recursive: true });
      await fsp.writeFile(target, specJson, "utf-8");
      console.log(JSON.stringify({ written: target }, null, 2));
    } else {
      console.log(specJson);
    }
    return;
  }

  if (args.command === "keygen") {
    const outDir = path.resolve(process.cwd(), args.outputDir === "output" ? "keys" : args.outputDir);
    await fsp.mkdir(outDir, { recursive: true });
    const pair = generateEd25519KeyPairPem();
    const privPath = path.join(outDir, "techfile_ed25519_private.pem");
    const pubPath = path.join(outDir, "techfile_ed25519_public.pem");
    await fsp.writeFile(privPath, pair.private_key_pem, { encoding: "utf-8", mode: 0o600 });
    await fsp.writeFile(pubPath, pair.public_key_pem, { encoding: "utf-8", mode: 0o644 });
    console.log(
      JSON.stringify(
        {
          algorithm: "ed25519",
          key_id: pair.key_id,
          fingerprint_sha256: pair.fingerprint_sha256,
          private_key_path: privPath,
          public_key_path: pubPath,
          note: "Store private key in a secret manager or CI secret (TECHFILE_SIGNING_PRIVATE_KEY_PEM). Do not commit private keys.",
        },
        null,
        2
      )
    );
    return;
  }

  if (args.command === "verify") {
    const fileArg = args.positionals[0] ?? args.input;
    const sigArg = args.positionals[1];
    if (!fileArg) {
      throw new Error("Usage: verify <technical_file.json> [signature.json]");
    }
    const rawTf = JSON.parse(await fsp.readFile(path.resolve(process.cwd(), fileArg), "utf-8")) as {
      evidence_packet?: EvidencePacket;
    } & Partial<EvidencePacket>;
    const packet = (rawTf.evidence_packet ?? rawTf) as EvidencePacket;
    if (!packet || !Array.isArray(packet.items)) {
      throw new Error("Input JSON does not contain a valid evidence_packet.");
    }

    const integrityResult = verifyEvidencePacket(packet, {
      allowLegacyWithoutChain: args.allowLegacy,
    });
    let signatureResult = null;
    if (sigArg) {
      const env = JSON.parse(
        await fsp.readFile(path.resolve(process.cwd(), sigArg), "utf-8")
      ) as DetachedSignatureEnvelope;
      signatureResult = verifyEvidenceManifestSignature(packet, env);
    }

    const allValid = integrityResult.valid && (signatureResult ? signatureResult.valid : true);
    console.log(
      JSON.stringify(
        {
          valid: allValid,
          integrity: integrityResult,
          ...(signatureResult ? { signature: signatureResult } : {}),
        },
        null,
        2
      )
    );
    if (!allValid) {
      process.exitCode = 1;
    }
    return;
  }

  if (args.command === "diff-rules") {
    const baseArg = args.positionals[0];
    const nextArg = args.positionals[1];
    if (!baseArg || !nextArg) {
      throw new Error("Usage: diff-rules <base_pack.json> <next_pack.json>");
    }
    const baseRaw = JSON.parse(await fsp.readFile(path.resolve(process.cwd(), baseArg), "utf-8"));
    const nextRaw = JSON.parse(await fsp.readFile(path.resolve(process.cwd(), nextArg), "utf-8"));
    const baseCheck = validateRulePack(baseRaw);
    if (!baseCheck.ok) throw new Error(`Invalid base rule pack: ${baseCheck.error}`);
    const nextCheck = validateRulePack(nextRaw);
    if (!nextCheck.ok) throw new Error(`Invalid next rule pack: ${nextCheck.error}`);
    console.log(JSON.stringify(diffRulePacks(baseCheck.pack, nextCheck.pack), null, 2));
    return;
  }

  if (args.command === "compare") {
    const baseArg = args.positionals[0];
    const candArg = args.positionals[1];
    if (!baseArg || !candArg) {
      throw new Error("Usage: compare <baseline_file.json> <candidate_file.json>");
    }
    const baseTf = JSON.parse(
      await fsp.readFile(path.resolve(process.cwd(), baseArg), "utf-8")
    ) as TechnicalFile;
    const candTf = JSON.parse(
      await fsp.readFile(path.resolve(process.cwd(), candArg), "utf-8")
    ) as TechnicalFile;
    const report = compareBatchSnapshots(
      extractSnapshotFromTechnicalFile(baseTf),
      extractSnapshotFromTechnicalFile(candTf)
    );
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  // Default: generate
  if (!args.input) {
    printHelp();
    process.exitCode = 1;
    return;
  }

  if (args.formats.length === 0) {
    throw new Error(
      "No valid export formats provided. Choose from: md,json,docx,pdf,pdfa,risk-pdf,audit-pdf,csv,risks-csv,gaps-csv"
    );
  }

  const inputPath = path.resolve(process.cwd(), args.input);
  const outDir = path.resolve(process.cwd(), args.outputDir);
  await fsp.mkdir(outDir, { recursive: true });

  const ext = path.extname(inputPath).toLowerCase();
  const parser = new TraceParser();

  let events;
  let report;
  if (ext === ".zip") {
    const zipBuf = await fsp.readFile(inputPath);
    const res = await parser.ingestZipBuffer(zipBuf, path.basename(inputPath), {
      redactIdentifiers: args.redact,
    });
    events = res.events;
    report = res.report;
  } else if (args.stream || ext === ".ndjson") {
    const streamFmt = ext === ".csv" ? "csv" : "jsonl";
    const res = await ingestTraceStream(fs.createReadStream(inputPath), {
      format: streamFmt,
      sourceName: path.basename(inputPath),
      redactIdentifiers: args.redact,
    });
    events = res.events;
    report = res.report;
  } else {
    const raw = await fsp.readFile(inputPath, "utf-8");
    const res = parser.ingestText(raw, path.basename(inputPath), {
      redactIdentifiers: args.redact,
    });
    events = res.events;
    report = res.report;
  }

  const generator = new TechnicalFileGenerator(
    args.systemName,
    args.systemVersion,
    args.provider,
    args.intendedPurpose
  );
  const technicalFile = generator.generate(events, null, null, { redacted: args.redact });
  const risks = buildInitialRiskRegister(events);
  const rb = new ReportBuilder(technicalFile, { risks });
  const baseName = sanitizeDownloadFilename(technicalFile.file_id);

  const writtenFiles: string[] = [];

  for (const fmt of args.formats) {
    let target = "";
    if (fmt === "md") {
      target = path.join(outDir, `${baseName}_technical_file.md`);
      await fsp.writeFile(target, rb.toMarkdown(), "utf-8");
    } else if (fmt === "json") {
      target = path.join(outDir, `${baseName}_technical_file.json`);
      await fsp.writeFile(target, rb.toJson(), "utf-8");
    } else if (fmt === "csv") {
      target = path.join(outDir, `${baseName}_evidence.csv`);
      await fsp.writeFile(target, rb.toEvidenceCsv(), "utf-8");
    } else if (fmt === "risks-csv") {
      target = path.join(outDir, `${baseName}_risk_register.csv`);
      await fsp.writeFile(target, rb.toRisksCsv(), "utf-8");
    } else if (fmt === "gaps-csv") {
      target = path.join(outDir, `${baseName}_compliance_gaps.csv`);
      await fsp.writeFile(target, rb.toGapsCsv(), "utf-8");
    } else if (fmt === "docx") {
      target = path.join(outDir, `${baseName}_technical_file.docx`);
      await fsp.writeFile(target, await rb.toDocxBuffer());
    } else if (fmt === "pdf") {
      target = path.join(outDir, `${baseName}_technical_file.pdf`);
      await fsp.writeFile(target, await rb.toPdfBuffer());
    } else if (fmt === "pdfa") {
      target = path.join(outDir, `${baseName}_technical_file_pdfa2b.pdf`);
      await fsp.writeFile(target, await rb.toPdfABuffer());
    } else if (fmt === "risk-pdf") {
      target = path.join(outDir, `${baseName}_risk_assessment.pdf`);
      await fsp.writeFile(target, await rb.toRiskPdfBuffer());
    } else if (fmt === "audit-pdf") {
      target = path.join(outDir, `${baseName}_audit_trail.pdf`);
      await fsp.writeFile(target, await rb.toAuditPdfBuffer());
    }
    if (target) writtenFiles.push(path.relative(process.cwd(), target));
  }

  if (args.sign && technicalFile.evidence_packet) {
    const env = await signEvidenceManifestWithProvider(technicalFile.evidence_packet);
    const sigPath = path.join(outDir, `${baseName}_signature.json`);
    await fsp.writeFile(sigPath, JSON.stringify(env, null, 2), "utf-8");
    writtenFiles.push(path.relative(process.cwd(), sigPath));
  }

  console.log(
    JSON.stringify(
      {
        file_id: technicalFile.file_id,
        events_ingested: events.length,
        detected_format: report.detected_format,
        quality_score: report.quality_score,
        risks_seeded: risks.length,
        written: writtenFiles,
      },
      null,
      2
    )
  );
}

const isCliEntry =
  typeof process.argv[1] === "string" &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isCliEntry) {
  runCli(process.argv.slice(2)).catch((err) => {
    console.error("CLI failed:", err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
