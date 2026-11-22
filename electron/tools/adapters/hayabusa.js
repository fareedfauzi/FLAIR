const fs = require("fs");
const path = require("path");
const { validateAdapterContract } = require("../contracts/adapter-contract");
const { buildScanCommand } = require("../../analyzers/sigma/evtx-scanner/command-builder");
const { normalizeHayabusaJsonl } = require("../../normalize/hayabusa-normalizer");

const contract = validateAdapterContract({
  id: "yamato.hayabusa", version: "1", displayName: "Hayabusa",
  platforms: ["win32-x64", "win32-arm64"], capabilities: ["evtx-detection", "timeline"],
  inputs: [{ kind: "evtx-directory", required: true }],
  outputs: [
    { id: "timeline", format: "hayabusa-jsonl", required: true, mediaType: "application/x-ndjson" },
    { id: "report", format: "html", required: false, mediaType: "text/html" },
  ],
  resources: { cpu: 3, memory: 2, io: 3, exclusive: ["hayabusa"] },
  execution: { kind: "subprocess", timeoutMs: 6 * 60 * 60 * 1000, network: false },
  licence: { id: "AGPL-3.0", redistributionReview: "required" },
});

function validateJsonl(filePath) {
  if (!fs.existsSync(filePath) || fs.statSync(filePath).size === 0) return false;
  const fd = fs.openSync(filePath, "r");
  try {
    const buffer = Buffer.alloc(Math.min(64 * 1024, fs.statSync(filePath).size));
    fs.readSync(fd, buffer, 0, buffer.length, 0);
    const first = buffer.toString("utf8").split(/\r?\n/).find((line) => line.trim());
    if (!first) return false;
    JSON.parse(first);
    return true;
  } catch { return false; } finally { fs.closeSync(fd); }
}

const hayabusaAdapter = {
  contract,
  async run(context) {
    const { input, config, executablePath, outputRoot, supervisor, caseId, jobId, signal } = context;
    const evtxDirectory = path.resolve(input.evtxDirectory);
    if (!fs.statSync(evtxDirectory).isDirectory()) throw new Error("Hayabusa input must be an EVTX directory");
    const timeline = path.join(outputRoot, "timeline.jsonl");
    const report = path.join(outputRoot, "report.html");
    const warnings = [];
    const command = buildScanCommand({
      dirPath: evtxDirectory,
      options: { ...config, outputMode: "jsonl", profile: config.profile || "verbose", version: config.toolVersion },
      outputPaths: { actualOutput: timeline, tmpOutput: timeline, tmpHtmlReport: report }, warnings,
    });
    const processResult = await supervisor({ executable: executablePath, args: command.args, cwd: path.dirname(executablePath) });
    if (processResult.cancelled) return { cancelled: true, processResult, outputs: [] };
    if (processResult.timedOut) throw Object.assign(new Error("Hayabusa timed out"), { processResult });
    if (processResult.exitCode !== 0) throw Object.assign(new Error(`Hayabusa exited with code ${processResult.exitCode}`), { processResult });
    if (!validateJsonl(timeline)) throw new Error("Hayabusa JSONL output is missing or invalid");
    const normalized = path.join(outputRoot, "normalized-detections.jsonl");
    const coverage = path.join(outputRoot, "normalization-coverage.json");
    const normalization = await normalizeHayabusaJsonl({ inputPath: timeline, outputPath: normalized, coveragePath: coverage, caseId, jobId, evidenceByFile: input.evidenceByFile || {}, signal });
    const outputs = [
      { filePath: timeline, mediaType: "application/x-ndjson", validate: validateJsonl },
      { filePath: normalized, mediaType: "application/x-ndjson", validate: (file) => fs.existsSync(file) },
      { filePath: coverage, mediaType: "application/json", validate: (file) => { try { JSON.parse(fs.readFileSync(file, "utf8")); return true; } catch { return false; } } },
    ];
    if (fs.existsSync(report)) outputs.push({ filePath: report, mediaType: "text/html", validate: (file) => fs.statSync(file).size > 0 });
    return { cancelled: false, processResult, outputs, warnings, normalization, handoff: { format: "hayabusa-jsonl", filePath: timeline, profile: command.profile } };
  },
};

module.exports = { hayabusaAdapter, validateJsonl };
