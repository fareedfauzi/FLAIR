/**
 * electron/export/contract.js — Stage 3 export contract constants.
 *
 * Single source of truth for the on-disk contract described in
 * docs/FLAIR_DATA_MODEL.md §9. Nothing in this module touches the filesystem.
 */

const CONTRACT = "flair.stage3";
const SCHEMA_VERSION = "1.0.0";
const SUPPORTED_MAJOR = 1;

/** Partition thresholds from §9.2: start a new part at the first one reached. */
const PART_MAX_RECORDS = 250000;
const PART_MAX_BYTES = 256 * 1024 * 1024;

const MEDIA_TYPE_JSON = "application/json";
const MEDIA_TYPE_JSONL = "application/x-ndjson";

const RECORD_TYPES = Object.freeze({
  CASE: "case",
  ASSET: "asset",
  EVIDENCE: "evidence",
  JOB: "job",
  TOOL_EXECUTION: "tool_execution",
  COVERAGE: "coverage",
  EVENT: "event",
  ARTIFACT: "artifact",
  DETECTION: "detection",
  RELATIONSHIP: "relationship",
  NOTE: "note",
  FINDING: "finding",
  BOOKMARK: "bookmark",
  TAG: "tag",
  TIMESKETCH: "timesketch",
});

/** Coverage status vocabulary from §6 (processing coverage). */
const COVERAGE_STATUSES = Object.freeze([
  "processed",
  "partial",
  "failed",
  "unsupported",
  "not-selected",
  "missing",
]);

const GAP_STATUSES = new Set(["partial", "failed", "unsupported", "missing"]);

class ExportError extends Error {
  constructor(message, code = "E_EXPORT") {
    super(message);
    this.name = "ExportError";
    this.code = code;
  }
}

class ExportCancelledError extends ExportError {
  constructor(message = "Export cancelled") {
    super(message, "E_EXPORT_CANCELLED");
    this.name = "ExportCancelledError";
  }
}

function schemaMajor(version) {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(String(version || "").trim());
  if (!match) return null;
  return Number(match[1]);
}

function assertSupportedSchemaVersion(version) {
  const major = schemaMajor(version);
  if (major === null) throw new ExportError(`Malformed schema_version: ${String(version)}`, "E_SCHEMA_VERSION");
  if (major > SUPPORTED_MAJOR) {
    throw new ExportError(`Unsupported Stage 3 major version: ${version}`, "E_SCHEMA_UNSUPPORTED");
  }
  return version;
}

/** POSIX-normalize a relative export path. Rejects escapes and absolute paths. */
function normalizeRelPath(input) {
  const text = String(input || "").replaceAll("\\", "/").trim();
  if (!text) throw new ExportError("Empty export path", "E_EXPORT_PATH");
  if (text.startsWith("/") || /^[A-Za-z]:/.test(text)) {
    throw new ExportError(`Export path must be relative: ${text}`, "E_EXPORT_PATH");
  }
  const parts = [];
  for (const segment of text.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") throw new ExportError(`Export path escapes the export root: ${text}`, "E_EXPORT_PATH");
    if (/[\x00-\x1f]/.test(segment)) throw new ExportError(`Control character in export path: ${text}`, "E_EXPORT_PATH");
    parts.push(segment);
  }
  if (parts.length === 0) throw new ExportError("Empty export path", "E_EXPORT_PATH");
  return parts.join("/");
}

function exportDirectoryName({ caseId, exportId }) {
  return `FLAIR-${caseId}-${exportId}`;
}

function incompleteDirectoryName({ caseId, exportId }) {
  // §9.3: cancellation leaves a clearly named incomplete temporary export and no
  // valid manifest. The dot prefix keeps it out of casual listings on POSIX.
  return `.FLAIR-${caseId}-${exportId}.incomplete`;
}

module.exports = {
  CONTRACT,
  SCHEMA_VERSION,
  SUPPORTED_MAJOR,
  PART_MAX_RECORDS,
  PART_MAX_BYTES,
  MEDIA_TYPE_JSON,
  MEDIA_TYPE_JSONL,
  RECORD_TYPES,
  COVERAGE_STATUSES,
  GAP_STATUSES,
  ExportError,
  ExportCancelledError,
  schemaMajor,
  assertSupportedSchemaVersion,
  normalizeRelPath,
  exportDirectoryName,
  incompleteDirectoryName,
};
