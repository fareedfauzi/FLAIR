const fs = require("fs");
const path = require("path");

const RESULT_SCHEMA = "flair.parser-parity/1.0.0";
const MANIFEST_SCHEMA = "flair.parser-qualification-manifest/1.0.0";

function requireString(value, label) {
  if (!String(value || "").trim()) throw new Error(`${label} is required`);
}

function validateManifest(manifest) {
  if (!manifest || typeof manifest !== "object") throw new Error("Qualification manifest must be an object");
  if (manifest.schema !== MANIFEST_SCHEMA) throw new Error(`Unsupported qualification manifest schema: ${String(manifest.schema)}`);
  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) throw new Error("Qualification manifest requires artifacts");
  const artifactIds = new Set();
  const caseIds = new Set();
  for (const artifact of manifest.artifacts) {
    requireString(artifact.id, "artifact.id");
    if (artifactIds.has(artifact.id)) throw new Error(`Duplicate artifact ID: ${artifact.id}`);
    artifactIds.add(artifact.id);
    if (!Array.isArray(artifact.candidates) || artifact.candidates.length === 0) throw new Error(`${artifact.id} requires candidates`);
    for (const candidate of artifact.candidates) {
      requireString(candidate.parserId, `${artifact.id}.candidate.parserId`);
      requireString(candidate.evidenceState, `${artifact.id}.${candidate.parserId}.evidenceState`);
    }
  }
  for (const qualificationCase of manifest.cases || []) {
    requireString(qualificationCase.id, "case.id");
    if (caseIds.has(qualificationCase.id)) throw new Error(`Duplicate qualification case ID: ${qualificationCase.id}`);
    caseIds.add(qualificationCase.id);
    if (!artifactIds.has(qualificationCase.artifactId)) throw new Error(`${qualificationCase.id} references unknown artifact ${qualificationCase.artifactId}`);
    if (!Array.isArray(qualificationCase.conditions) || qualificationCase.conditions.length === 0) throw new Error(`${qualificationCase.id} requires conditions`);
  }
  return manifest;
}

function normalizeTimestamp(value) {
  const text = String(value ?? "").trim();
  if (!text) return { state: "empty", value: null };
  const match = text.match(/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/i);
  if (!match) {
    return { state: "invalid", value: null };
  }
  if (!match[1]) return { state: "ambiguous", value: null };
  const parsed = Date.parse(text.includes("T") ? text : text.replace(" ", "T"));
  return Number.isFinite(parsed) ? { state: "valid", value: new Date(parsed).toISOString() } : { state: "invalid", value: null };
}

function summarizeRows(rows, { requiredFields = [], timestampFields = [] } = {}) {
  const records = Array.isArray(rows) ? rows : [];
  const fieldCoverage = Object.fromEntries(requiredFields.map((field) => [field, 0]));
  const timestamps = Object.fromEntries(timestampFields.map((field) => [field, { valid: 0, empty: 0, ambiguous: 0, invalid: 0, minUtc: null, maxUtc: null }]));
  let errorRows = 0;
  for (const row of records) {
    if (!row || typeof row !== "object" || Array.isArray(row)) { errorRows++; continue; }
    for (const field of requiredFields) if (row[field] !== null && row[field] !== undefined && row[field] !== "") fieldCoverage[field]++;
    for (const field of timestampFields) {
      const normalized = normalizeTimestamp(row[field]);
      const stats = timestamps[field];
      stats[normalized.state]++;
      if (normalized.value) {
        if (!stats.minUtc || normalized.value < stats.minUtc) stats.minUtc = normalized.value;
        if (!stats.maxUtc || normalized.value > stats.maxUtc) stats.maxUtc = normalized.value;
      }
    }
  }
  return { rowCount: records.length, errorRows, fieldCoverage, timestamps };
}

async function measureParser({ caseId, artifactId, parserId, parserVersion, sourceSha256, run, summarize = (value) => value }) {
  for (const [label, value] of Object.entries({ caseId, artifactId, parserId, parserVersion })) requireString(value, label);
  if (!/^[0-9a-f]{64}$/i.test(String(sourceSha256 || ""))) throw new Error("sourceSha256 must be a SHA-256 digest");
  if (typeof run !== "function") throw new Error("run must be a function");
  const before = process.memoryUsage();
  let peakRss = before.rss;
  let peakHeapUsed = before.heapUsed;
  const sampler = setInterval(() => {
    const memory = process.memoryUsage();
    peakRss = Math.max(peakRss, memory.rss);
    peakHeapUsed = Math.max(peakHeapUsed, memory.heapUsed);
  }, 5);
  sampler.unref?.();
  const started = process.hrtime.bigint();
  try {
    const value = await run();
    const durationMs = Number(process.hrtime.bigint() - started) / 1e6;
    const after = process.memoryUsage();
    peakRss = Math.max(peakRss, after.rss);
    peakHeapUsed = Math.max(peakHeapUsed, after.heapUsed);
    return {
      schema: RESULT_SCHEMA, caseId, artifactId, parserId, parserVersion, sourceSha256: sourceSha256.toLowerCase(), state: "completed",
      durationMs: Number(durationMs.toFixed(3)),
      memory: { rssBefore: before.rss, rssAfter: after.rss, peakRss, heapBefore: before.heapUsed, heapAfter: after.heapUsed, peakHeapUsed },
      summary: summarize(value), error: null,
    };
  } catch (error) {
    const after = process.memoryUsage();
    return {
      schema: RESULT_SCHEMA, caseId, artifactId, parserId, parserVersion, sourceSha256: sourceSha256.toLowerCase(), state: "failed",
      durationMs: Number((Number(process.hrtime.bigint() - started) / 1e6).toFixed(3)),
      memory: { rssBefore: before.rss, rssAfter: after.rss, peakRss: Math.max(peakRss, after.rss), heapBefore: before.heapUsed, heapAfter: after.heapUsed, peakHeapUsed: Math.max(peakHeapUsed, after.heapUsed) },
      summary: null, error: { name: error.name || "Error", message: error.message || String(error) },
    };
  } finally {
    clearInterval(sampler);
  }
}

function compareCompletedResults(results, { requiredFields = [], timestampFields = [] } = {}) {
  const completed = results.filter((result) => result?.state === "completed");
  if (completed.length < 2) return { state: "blocked", reason: "At least two completed results for the same source fixture are required" };
  const identity = `${completed[0].caseId}\n${completed[0].artifactId}`;
  if (completed.some((result) => `${result.caseId}\n${result.artifactId}` !== identity)) throw new Error("Parity comparison requires one case and artifact");
  if (completed.some((result) => result.sourceSha256 !== completed[0].sourceSha256)) throw new Error("Parity comparison requires the exact same source SHA-256");
  const baseline = completed[0];
  const differences = [];
  for (const candidate of completed.slice(1)) {
    if (candidate.summary.rowCount !== baseline.summary.rowCount) differences.push({ parserId: candidate.parserId, metric: "rowCount", baseline: baseline.summary.rowCount, actual: candidate.summary.rowCount });
    for (const field of requiredFields) {
      const expected = baseline.summary.fieldCoverage?.[field] ?? null;
      const actual = candidate.summary.fieldCoverage?.[field] ?? null;
      if (actual !== expected) differences.push({ parserId: candidate.parserId, metric: `fieldCoverage.${field}`, baseline: expected, actual });
    }
    for (const field of timestampFields) {
      for (const metric of ["valid", "empty", "ambiguous", "invalid", "minUtc", "maxUtc"]) {
        const expected = baseline.summary.timestamps?.[field]?.[metric] ?? null;
        const actual = candidate.summary.timestamps?.[field]?.[metric] ?? null;
        if (actual !== expected) differences.push({ parserId: candidate.parserId, metric: `timestamps.${field}.${metric}`, baseline: expected, actual });
      }
    }
  }
  return { state: differences.length ? "different" : "equivalent", baselineParserId: baseline.parserId, comparedParserIds: completed.slice(1).map((result) => result.parserId), differences };
}

function auditManifest(manifest, { junteiContractVersion = null } = {}) {
  validateManifest(manifest);
  const blockers = [];
  const warnings = [];
  const juntei = manifest.tools?.juntei;
  if (juntei && junteiContractVersion && !String(junteiContractVersion).includes(juntei.version)) {
    blockers.push({
      id: "juntei-contract-version-drift",
      message: `Juntei contract identifies ${junteiContractVersion}; qualification target is ${juntei.version} at ${juntei.commit}`,
    });
  }
  for (const artifact of manifest.artifacts) {
    const completed = artifact.candidates.filter((candidate) => candidate.evidenceState === "completed");
    if (completed.length < 2) warnings.push({ id: `no-parity:${artifact.id}`, message: `${artifact.id} has fewer than two completed same-source parser results` });
  }
  return { state: blockers.length ? "blocked" : warnings.length ? "partial" : "ready", blockers, warnings };
}

function writeJsonAtomic(filePath, value) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const temporary = `${resolved}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, "utf8");
  fs.renameSync(temporary, resolved);
}

module.exports = {
  MANIFEST_SCHEMA, RESULT_SCHEMA, auditManifest, compareCompletedResults, measureParser,
  normalizeTimestamp, summarizeRows, validateManifest, writeJsonAtomic,
};
