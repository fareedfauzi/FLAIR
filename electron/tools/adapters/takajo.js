const fs = require("fs");
const path = require("path");
const { validateAdapterContract } = require("../contracts/adapter-contract");
const { validateJsonl } = require("./hayabusa");

const contract = validateAdapterContract({
  id: "yamato.takajo", version: "1", displayName: "Takajo",
  platforms: ["win32-x64", "win32-arm64"], capabilities: ["hayabusa-post-analysis"],
  inputs: [{ kind: "hayabusa-jsonl", required: true }],
  outputs: [{ id: "automagic", format: "directory", required: true, mediaType: "application/octet-stream" }],
  resources: { cpu: 2, memory: 2, io: 2, exclusive: ["takajo"] },
  execution: { kind: "subprocess", timeoutMs: 4 * 60 * 60 * 1000, network: false },
  licence: { id: "AGPL-3.0", redistributionReview: "required" },
});

function filesRecursive(root) {
  const results = [];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const item = path.join(root, entry.name);
    if (entry.isDirectory()) results.push(...filesRecursive(item));
    else if (entry.isFile()) results.push(item);
  }
  return results;
}

const takajoAdapter = {
  contract,
  async run(context) {
    const { input, config, executablePath, outputRoot, supervisor } = context;
    const timelinePath = path.resolve(input.timelinePath);
    if (!validateJsonl(timelinePath)) throw new Error("Takajo requires a valid Hayabusa JSONL timeline");
    if (input.sourceAdapterId !== "yamato.hayabusa" || !input.sourceJobId) throw new Error("Takajo input must reference a completed Hayabusa job");
    const resultsDirectory = path.join(outputRoot, "automagic");
    const args = ["automagic", "-t", timelinePath, "-o", resultsDirectory, "--skipProgressBar", "--quiet"];
    if (config.level) args.push("--level", config.level);
    const processResult = await supervisor({ executable: executablePath, args, cwd: path.dirname(executablePath) });
    if (processResult.cancelled) return { cancelled: true, processResult, outputs: [] };
    if (processResult.timedOut) throw Object.assign(new Error("Takajo timed out"), { processResult });
    if (processResult.exitCode !== 0) throw Object.assign(new Error(`Takajo exited with code ${processResult.exitCode}`), { processResult });
    if (!fs.existsSync(resultsDirectory)) throw new Error("Takajo produced no output directory");
    const files = filesRecursive(resultsDirectory);
    if (!files.length) throw new Error("Takajo produced no result files");
    return { cancelled: false, processResult, outputs: files.map((filePath) => ({ filePath, mediaType: path.extname(filePath).toLowerCase() === ".csv" ? "text/csv" : "application/octet-stream", validate: (file) => fs.statSync(file).size >= 0 })) };
  },
};

module.exports = { takajoAdapter, filesRecursive };
