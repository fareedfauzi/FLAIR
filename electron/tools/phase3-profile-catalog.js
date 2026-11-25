const fs = require("fs");
const path = require("path");

const CATALOG_PATH = path.resolve(__dirname, "../../qualification/phase3-tool-profiles-v1.json");
const MODES = new Set(["managed-external", "import-only", "profile-only"]);

function validateProfileCatalog(value) {
  if (value?.contractId !== "flair.phase3.tool-profiles" || value?.contractVersion !== 1) throw new Error("Unsupported Phase 3 tool profile contract");
  if (!Array.isArray(value.profiles) || !value.profiles.length) throw new Error("Tool profiles are required");
  const ids = new Set();
  for (const profile of value.profiles) {
    if (!/^[a-z0-9]+(?:[.-][a-z0-9]+)+$/.test(profile.id || "")) throw new Error(`Invalid profile id: ${profile.id}`);
    if (ids.has(profile.id)) throw new Error(`Duplicate profile id: ${profile.id}`);
    ids.add(profile.id);
    if (!/^P3-\d{3}[a-z]?(?:\/P3-\d{3}[a-z]?)?$/.test(profile.taskId || "")) throw new Error(`Invalid task id for ${profile.id}`);
    if (!MODES.has(profile.mode)) throw new Error(`Invalid mode for ${profile.id}`);
    if (!profile.license || !profile.redistribution || typeof profile.network !== "boolean") throw new Error(`Incomplete governance for ${profile.id}`);
    if (profile.network) throw new Error(`Network-enabled profile is forbidden: ${profile.id}`);
    if (!Array.isArray(profile.formats) || !profile.formats.length || !Array.isArray(profile.filePatterns) || !profile.filePatterns.length) throw new Error(`Incomplete output contract for ${profile.id}`);
    if (profile.mode === "profile-only" && profile.producerVersion !== "producer-identity-unverified") throw new Error(`Profile-only identity must remain explicitly unverified: ${profile.id}`);
  }
  return Object.freeze(structuredClone(value));
}

function loadProfileCatalog(filePath = CATALOG_PATH) {
  return validateProfileCatalog(JSON.parse(fs.readFileSync(filePath, "utf8")));
}

function getToolProfile(profileId, catalog = loadProfileCatalog()) {
  const profile = catalog.profiles.find((item) => item.id === profileId);
  if (!profile) throw new Error(`Unknown Phase 3 tool profile: ${profileId}`);
  return profile;
}

module.exports = { CATALOG_PATH, getToolProfile, loadProfileCatalog, validateProfileCatalog };
