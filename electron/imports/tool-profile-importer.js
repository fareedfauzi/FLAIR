const path = require("path");
const { uuidV7 } = require("../cases/ids");
const { getToolProfile, loadProfileCatalog } = require("../tools/phase3-profile-catalog");
const { inspectScannerSource } = require("./scanner-result-importer");

function profileFormat(profile, filePath) {
  const extension = path.extname(filePath).toLowerCase();
  if ([".csv", ".tsv"].includes(extension) && profile.formats.some((item) => ["csv", "tsv"].includes(item))) return "csv";
  if ([".jsonl", ".ndjson"].includes(extension) && profile.formats.includes("jsonl")) return "jsonl";
  if (extension === ".json" && profile.formats.includes("json")) return "json";
  throw new Error(`${profile.name} does not accept ${extension || "this file type"} through the canonical record importer`);
}

async function inspectToolProfileSource(profileId, filePath) {
  const profile = getToolProfile(profileId);
  if (profile.mode === "profile-only") throw new Error(`${profile.name} is blocked until its producer identity and output contract are verified`);
  const format = profileFormat(profile, filePath);
  const inspection = await inspectScannerSource(filePath, { format });
  const headers = new Set(inspection.headers);
  const mapping = Object.fromEntries(Object.entries(profile.mapping || {}).filter(([, source]) => headers.has(String(source).split(".")[0])));
  return { profile, ...inspection, suggestedMapping: { ...inspection.suggestedMapping, ...mapping }, qualificationState: profile.producerVersion.startsWith("qualified:") ? "qualified" : "contract-implemented-fixture-qualification-pending" };
}

function listToolProfiles() { return loadProfileCatalog().profiles; }

function recordToolProfileImport(db, { caseId, profileId, producerVersion, scannerImportId, qualificationState, details = {} }) {
  const id = uuidV7();
  db.prepare(`INSERT INTO tool_profile_imports(tool_profile_import_id, case_id, profile_id, profile_contract_version, producer_version, scanner_import_id, qualification_state, created_at_utc, details_json) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)`)
    .run(id, caseId, profileId, producerVersion || null, scannerImportId || null, qualificationState, new Date().toISOString(), JSON.stringify(details));
  return id;
}

module.exports = { inspectToolProfileSource, listToolProfiles, profileFormat, recordToolProfileImport };
