/**
 * electron/export/stage3-reader.js — P5-008 reference Stage 3 validator/reader.
 *
 * This is the consumer-side contract check: it validates an export directory the
 * way an independent reader would, so "the exporter thinks it is fine" is never
 * the acceptance criterion.
 *
 * Guarantees:
 *  - an unsupported contract major is rejected before any record is read;
 *  - unknown optional fields are ignored (a 1.x minor addition cannot break it);
 *  - every listed file exists with the recorded size and SHA-256;
 *  - checksums.sha256 and the root hash verify, so a one-byte mutation fails;
 *  - every JSONL record parses, carries record_type/schema_version and validates
 *    against its bundled schema;
 *  - per-dataset record counts match completeness.exported_record_counts and the
 *    manifest's own partition counts;
 *  - detection evidence links and analyst relationships resolve to exported IDs.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const readline = require("readline");

const { CONTRACT, SUPPORTED_MAJOR, ExportError, normalizeRelPath, schemaMajor } = require("./contract");
const { MANIFEST_FILE, CHECKSUMS_FILE, checksumText, computeRootHash } = require("./manifest");
const { validateSchema, formatErrors } = require("./schema-validator");
const { isPathInside } = require("../utils/path-authorizer");

const SCHEMA_DIR = path.join(__dirname, "schemas");
const SCHEMA_BY_ID = Object.freeze({
  "manifest-1.0.0": "manifest-1.0.0.schema.json",
  "event-1.0.0": "event-1.0.0.schema.json",
  "artifact-1.0.0": "artifact-1.0.0.schema.json",
  "detection-1.0.0": "detection-1.0.0.schema.json",
  "analyst-1.0.0": "analyst-1.0.0.schema.json",
  "coverage-1.0.0": "coverage-1.0.0.schema.json",
  "case-1.0.0": "case-1.0.0.schema.json",
});

const schemaCache = new Map();

function loadSchema(id) {
  if (schemaCache.has(id)) return schemaCache.get(id);
  const file = SCHEMA_BY_ID[id];
  if (!file) throw new ExportError(`Unknown schema id: ${id}`, "E_SCHEMA_UNKNOWN");
  const schema = JSON.parse(fs.readFileSync(path.join(SCHEMA_DIR, file), "utf8"));
  schemaCache.set(id, schema);
  return schema;
}

/** Dataset name for a payload path, used for count reconciliation. */
function datasetForPath(relativePath) {
  const rel = relativePath.replaceAll("\\", "/");
  if (rel.startsWith("data/events/")) return "events";
  if (rel.startsWith("data/artifacts/")) return "artifacts";
  if (rel.startsWith("data/detections/")) return "detections";
  if (rel.startsWith("data/relationships/")) return "relationships";
  if (rel === "processing/coverage.jsonl") return "coverage";
  if (rel === "processing/jobs.jsonl") return "jobs";
  if (rel === "processing/tool-executions.jsonl") return "tool_executions";
  if (rel === "case/assets.jsonl") return "assets";
  if (rel === "case/evidence.jsonl") return "evidence";
  if (rel === "analyst/notes.jsonl") return "notes";
  if (rel === "analyst/findings.jsonl") return "findings";
  if (rel === "analyst/bookmarks.jsonl") return "bookmarks";
  if (rel === "analyst/tags.jsonl") return "tags";
  return null;
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  try {
    for (;;) {
      const read = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (read <= 0) break;
      hash.update(buffer.subarray(0, read));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

async function* readJsonlRecords(filePath) {
  const stream = fs.createReadStream(filePath, { encoding: "utf8" });
  const lines = readline.createInterface({ input: stream, crlfDelay: Infinity });
  let lineNumber = 0;
  for await (const line of lines) {
    lineNumber += 1;
    if (line.trim() === "") continue;
    yield { line, lineNumber };
  }
}

function parseChecksums(text) {
  const entries = new Map();
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    const match = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (!match) return { entries, malformed: line };
    entries.set(normalizeRelPath(match[2]), match[1]);
  }
  return { entries, malformed: null };
}

/**
 * Validate one export directory.
 * @param {string} directory
 * @returns {Promise<{ok: boolean, errors: Array, warnings: string[], manifest: object|null, stats: object}>}
 */
async function validateExportDirectory(directory) {
  const root = path.resolve(directory);
  const errors = [];
  const warnings = [];
  const addError = (code, filePath, message) => errors.push({ code, path: filePath, message });

  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    addError("E_EXPORT_DIRECTORY", directory, "Export directory does not exist");
    return { ok: false, errors, warnings, manifest: null, stats: {} };
  }

  const manifestPath = path.join(root, MANIFEST_FILE);
  if (!fs.existsSync(manifestPath)) {
    addError("E_MANIFEST_MISSING", MANIFEST_FILE, "No manifest.json: an incomplete export is never valid");
    return { ok: false, errors, warnings, manifest: null, stats: {} };
  }
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  } catch (error) {
    addError("E_MANIFEST_JSON", MANIFEST_FILE, `manifest.json is not valid JSON: ${error.message}`);
    return { ok: false, errors, warnings, manifest: null, stats: {} };
  }

  if (manifest.contract !== CONTRACT) addError("E_CONTRACT", MANIFEST_FILE, `contract must be ${CONTRACT}`);
  const major = schemaMajor(manifest.schema_version);
  if (major === null) {
    addError("E_SCHEMA_VERSION", MANIFEST_FILE, `malformed schema_version: ${manifest.schema_version}`);
  } else if (major > SUPPORTED_MAJOR) {
    // Rejection happens before any record is read: a 2.x export may mean
    // something different by the same field names.
    addError("E_SCHEMA_UNSUPPORTED", MANIFEST_FILE, `unsupported major version ${manifest.schema_version}`);
    return { ok: false, errors, warnings, manifest, stats: {} };
  }

  const manifestSchema = validateSchema(manifest, loadSchema("manifest-1.0.0"));
  if (!manifestSchema.valid) addError("E_MANIFEST_SCHEMA", MANIFEST_FILE, formatErrors(manifestSchema.errors));

  // — files: existence, size, hash
  const listed = new Map();
  let stats = { files: 0, records: 0, datasets: {} };
  for (const entry of Array.isArray(manifest.files) ? manifest.files : []) {
    let rel;
    try {
      rel = normalizeRelPath(entry.path);
    } catch (error) {
      addError("E_EXPORT_PATH", entry.path, error.message);
      continue;
    }
    listed.set(rel, entry);
    const absolute = path.join(root, rel);
    if (!isPathInside(absolute, root)) {
      addError("E_EXPORT_PATH", rel, "file path escapes the export root");
      continue;
    }
    if (!fs.existsSync(absolute)) {
      addError("E_FILE_MISSING", rel, "listed in manifest but missing on disk");
      continue;
    }
    const size = fs.statSync(absolute).size;
    if (entry.bytes !== undefined && entry.bytes !== size) {
      addError("E_FILE_SIZE", rel, `manifest says ${entry.bytes} bytes, file is ${size}`);
    }
    const digest = sha256File(absolute);
    if (digest !== entry.sha256) {
      addError("E_FILE_HASH", rel, "content hash does not match the manifest");
    }
    stats.files += 1;
  }

  // Every payload file on disk must be listed; an unlisted file is a tamper or a
  // stray write from an interrupted run.
  const walk = (current) => {
    for (const dirent of fs.readdirSync(current, { withFileTypes: true })) {
      const absolute = path.join(current, dirent.name);
      const rel = normalizeRelPath(path.relative(root, absolute));
      if (dirent.isDirectory()) walk(absolute);
      else if (rel !== MANIFEST_FILE && rel !== CHECKSUMS_FILE && !listed.has(rel)) {
        addError("E_FILE_UNLISTED", rel, "file exists in the export but is not in the manifest");
      }
    }
  };
  walk(root);

  // — checksums + root hash
  const checksumsPath = path.join(root, CHECKSUMS_FILE);
  if (!fs.existsSync(checksumsPath)) {
    addError("E_CHECKSUMS_MISSING", CHECKSUMS_FILE, "checksums.sha256 is required");
  } else {
    const { entries, malformed } = parseChecksums(fs.readFileSync(checksumsPath, "utf8"));
    if (malformed) addError("E_CHECKSUMS_FORMAT", CHECKSUMS_FILE, `malformed line: ${malformed}`);
    for (const [rel, entry] of listed) {
      if (!entries.has(rel)) addError("E_CHECKSUM_MISSING", rel, "not present in checksums.sha256");
      else if (entries.get(rel) !== entry.sha256) addError("E_CHECKSUM_MISMATCH", rel, "checksums.sha256 disagrees with the manifest");
    }
    for (const rel of entries.keys()) {
      if (!listed.has(rel) && rel !== MANIFEST_FILE) addError("E_CHECKSUM_EXTRA", rel, "checksum listed for a file the manifest does not list");
    }
    const expectedChecksums = checksumText([...manifest.files, {
      path: MANIFEST_FILE,
      sha256: sha256File(manifestPath),
    }]);
    if (expectedChecksums !== fs.readFileSync(checksumsPath, "utf8")) {
      addError("E_CHECKSUMS_STALE", CHECKSUMS_FILE, "checksums.sha256 is not the canonical content for this manifest");
    }
  }
  const computedRoot = computeRootHash(manifest.files || []);
  if (manifest.root_hash?.value !== computedRoot) {
    addError("E_ROOT_HASH", "root_hash", "root hash does not match the file list");
  }
  if (manifest.root_hash?.algorithm !== "sha256-merkle-v1") {
    addError("E_ROOT_HASH_ALGORITHM", "root_hash", `unsupported root hash algorithm: ${manifest.root_hash?.algorithm}`);
  }

  // — records: parse, schema, collect IDs
  const eventIds = new Set();
  const artifactIds = new Set();
  const detectionLinks = [];
  const relationships = [];
  const jobIds = new Set();
  const executions = new Set();
  const nativeIds = new Set((manifest.native_outputs || []).map((entry) => entry.native_output_id));

  for (const [rel, entry] of listed) {
    const absolute = path.join(root, rel);
    if (!fs.existsSync(absolute)) continue;
    if (!rel.endsWith(".jsonl")) continue;
    const schemaId = entry.schema || null;
    const schema = schemaId ? loadSchema(schemaId) : null;
    // Interoperability files are derived projections (§9.2): they never carry the
    // Stage 3 envelope, so they are checked against the projection's own shape.
    const projection = rel.startsWith("interoperability/");
    let count = 0;
    try {
      for await (const { line, lineNumber } of readJsonlRecords(absolute)) {
        count += 1;
        let record;
        try {
          record = JSON.parse(line);
        } catch (error) {
          addError("E_RECORD_JSON", `${rel}:${lineNumber}`, `invalid JSON: ${error.message}`);
          continue;
        }
        if (!record || typeof record !== "object") {
          addError("E_RECORD_SHAPE", `${rel}:${lineNumber}`, "record is not an object");
          continue;
        }
        if (projection) {
          for (const field of ["message", "datetime", "timestamp_desc"]) {
            if (!(field in record)) addError("E_PROJECTION_SHAPE", `${rel}:${lineNumber}`, `projection record is missing ${field}`);
          }
          if (typeof record.message !== "string" || record.message === "") {
            addError("E_PROJECTION_SHAPE", `${rel}:${lineNumber}`, "projection message must be a non-empty string");
          }
          continue;
        }
        if (!record.record_type) addError("E_RECORD_TYPE", `${rel}:${lineNumber}`, "record_type is required");
        if (!record.schema_version) addError("E_RECORD_VERSION", `${rel}:${lineNumber}`, "schema_version is required");
        if (schema) {
          const result = validateSchema(record, schema);
          if (!result.valid) addError("E_RECORD_SCHEMA", `${rel}:${lineNumber}`, formatErrors(result.errors));
        }
        if (record.record_type === "event" && record.record_id) eventIds.add(record.record_id);
        if (record.record_type === "artifact" && record.artifact_record_id) artifactIds.add(record.artifact_record_id);
        if (record.record_type === "detection" && Array.isArray(record.evidence_links)) {
          detectionLinks.push({ rel, lineNumber, id: record.detection_hit_id, links: record.evidence_links });
        }
        if (record.record_type === "relationship") relationships.push({ rel, lineNumber, record });
        if (record.record_type === "job" && record.job_id) jobIds.add(record.job_id);
        if (record.record_type === "tool_execution" && record.execution_id) executions.add(record.execution_id);
      }
    } catch (error) {
      addError("E_RECORD_READ", rel, `failed to read records: ${error.message}`);
      continue;
    }
    if (entry.records !== null && entry.records !== undefined && entry.records !== count) {
      addError("E_RECORD_COUNT", rel, `manifest says ${entry.records} records, file has ${count}`);
    }
    const dataset = datasetForPath(rel);
    if (dataset) {
      stats.datasets[dataset] = (stats.datasets[dataset] || 0) + count;
      stats.records += count;
    }
  }

  // — counts must reconcile with what the exporter claimed it wrote
  const exportedCounts = manifest.completeness?.exported_record_counts || {};
  for (const [dataset, claimed] of Object.entries(exportedCounts)) {
    const observed = stats.datasets[dataset] || 0;
    if (Number(claimed) !== observed) {
      addError("E_COUNT_MISMATCH", `completeness.${dataset}`, `manifest claims ${claimed} exported ${dataset} records, files contain ${observed}`);
    }
  }

  // — references must resolve inside the export
  for (const detection of detectionLinks) {
    for (const link of detection.links) {
      const resolved = link.record_type === "event" ? eventIds.has(link.record_id) : artifactIds.has(link.record_id);
      if (!resolved) {
        addError("E_REFERENCE", `${detection.rel}:${detection.lineNumber}`, `detection ${detection.id} links to missing ${link.record_type} ${link.record_id}`);
      }
    }
  }
  for (const { rel, lineNumber, record } of relationships) {
    const check = (type, id) => {
      if (["event", "forensic_event"].includes(type) && !eventIds.has(id)) {
        addError("E_REFERENCE", `${rel}:${lineNumber}`, `relationship ${record.link_id} references missing event ${id}`);
      }
      if (["artifact", "parsed_artifact"].includes(type) && !artifactIds.has(id)) {
        addError("E_REFERENCE", `${rel}:${lineNumber}`, `relationship ${record.link_id} references missing artifact ${id}`);
      }
    };
    check(record.subject_type, record.subject_id);
    check(record.object_type, record.object_id);
  }

  for (const [rel] of listed) {
    if (!rel.startsWith("data/events/")) continue;
    for await (const { line, lineNumber } of readJsonlRecords(path.join(root, rel))) {
      let record;
      try { record = JSON.parse(line); } catch { continue; }
      const provenance = record.provenance || {};
      if (provenance.job_id && !jobIds.has(provenance.job_id)) {
        addError("E_REFERENCE", `${rel}:${lineNumber}`, `event provenance references unknown job ${provenance.job_id}`);
      }
      if (provenance.tool_execution_id && !executions.has(provenance.tool_execution_id)) {
        addError("E_REFERENCE", `${rel}:${lineNumber}`, `event provenance references unknown tool execution ${provenance.tool_execution_id}`);
      }
      if (provenance.native_output_id && nativeIds.size > 0 && !nativeIds.has(provenance.native_output_id)) {
        warnings.push(`${rel}:${lineNumber}: native output ${provenance.native_output_id} is not catalogued in the manifest`);
      }
    }
  }

  // — the unknown-timestamp partition must never coerce a timestamp
  for (const [rel] of listed) {
    if (!rel.includes("month=unknown")) continue;
    for await (const { line, lineNumber } of readJsonlRecords(path.join(root, rel))) {
      let record;
      try { record = JSON.parse(line); } catch { continue; }
      if (record.timestamp?.utc !== null) {
        addError("E_TIMESTAMP_COERCED", `${rel}:${lineNumber}`, "unknown partition contains a non-null utc timestamp");
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    manifest,
    stats: { ...stats, eventIds: eventIds.size, artifactIds: artifactIds.size },
  };
}

module.exports = {
  validateExportDirectory,
  readJsonlRecords,
  datasetForPath,
  loadSchema,
  SCHEMA_BY_ID,
  sha256File,
};
