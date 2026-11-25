const path = require("path");
const { getToolProfile } = require("../phase3-profile-catalog");

function absolute(value, label) {
  if (!path.isAbsolute(String(value || ""))) throw new Error(`${label} must be an absolute path`);
  return path.resolve(value);
}

function buildPhase3CommandPlan(profileId, options = {}) {
  const profile = getToolProfile(profileId);
  if (profile.mode !== "managed-external") throw new Error(`${profileId} is ${profile.mode}; FLAIR may not execute it`);
  const executable = absolute(options.executablePath, "Executable");
  const input = absolute(options.inputPath, "Input");
  const output = absolute(options.outputPath, "Output");
  if (profileId === "withsecure.chainsaw-v2") {
    if (!options.rulesPath) throw new Error("Chainsaw requires an explicitly selected local rules directory");
    return { executable, args: ["hunt", input, "--rules", absolute(options.rulesPath, "Rules"), "--json", "--output", output], cwd: path.dirname(executable), network: false, shell: false };
  }
  if (profileId === "volatilityfoundation.volatility3") {
    if (!/^[a-z0-9_.]+$/i.test(options.plugin || "")) throw new Error("Volatility plugin name is invalid");
    if (!options.symbolsPath) throw new Error("Volatility requires a local symbol/cache directory for offline execution");
    return { executable, args: ["-f", input, "--symbol-dirs", absolute(options.symbolsPath, "Symbols"), "-r", "json", options.plugin], cwd: path.dirname(executable), outputPath: output, network: false, shell: false };
  }
  if (profileId === "simsong.bulk-extractor") {
    const scanners = [...new Set(options.scanners || [])];
    if (scanners.some((item) => !/^[a-z0-9_]+$/i.test(item))) throw new Error("bulk_extractor scanner name is invalid");
    const args = ["-o", output];
    for (const scanner of scanners) args.push("-e", scanner);
    args.push(input);
    if (args.includes("-Z")) throw new Error("Destructive bulk_extractor erase mode is forbidden");
    return { executable, args, cwd: path.dirname(executable), network: false, shell: false };
  }
  throw new Error(`No command-plan implementation for ${profileId}`);
}

module.exports = { buildPhase3CommandPlan };
