const crypto = require("crypto");
const path = require("path");

function sha256(value) { return crypto.createHash("sha256").update(value).digest("hex"); }

function buildMemoryYaraPlan(options = {}) {
  if (options.enabled !== true) return { enabled: false, reason: "managed-memory-yara-disabled-by-default" };
  if (options.analystApproved !== true) throw new Error("Memory YARA requires explicit analyst approval for this run");
  if (!path.isAbsolute(String(options.rulesPath || "")) || !/^[a-f0-9]{64}$/i.test(options.rulesSha256 || "")) throw new Error("A local YARA ruleset and verified SHA-256 are required");
  if (!String(options.rulesLicense || "").trim()) throw new Error("YARA ruleset licence/provenance is required");
  const limits = { maxMatches: Math.max(1, Math.min(100000, Number(options.maxMatches) || 10000)), timeoutSeconds: Math.max(1, Math.min(3600, Number(options.timeoutSeconds) || 300)) };
  return { enabled: true, engine: "memprocfs-managed-yara", rulesPath: path.resolve(options.rulesPath), rulesSha256: options.rulesSha256.toLowerCase(), rulesLicense: options.rulesLicense, network: false, limits, configurationSha256: sha256(JSON.stringify({ rulesSha256: options.rulesSha256.toLowerCase(), limits })) };
}

module.exports = { buildMemoryYaraPlan };
