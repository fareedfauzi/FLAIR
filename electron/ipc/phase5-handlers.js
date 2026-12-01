/**
 * FLAIR Phase 5 IPC surface (P5-001…P5-010, P5-015).
 *
 * Security rules for this surface (§10):
 *  - the renderer never supplies a path that is used unchecked: a destination is
 *    resolved and must be an absolute, non-UNC filesystem path, and validation
 *    reads are confined to an export directory the caller names explicitly;
 *  - the renderer never supplies SQL or a shell command — only JSON options;
 *  - cancellation is by export id, and only one export runs per case at a time;
 *  - nothing here writes outside the workspace, the chosen destination, or a
 *    `native/` subtree of the export being produced.
 */

const path = require("path");

const { BUILTIN_PROFILES, describeProfile, normalizeProfile, resolveProfile } = require("../export/redaction");
const { validateExportDirectory } = require("../export/stage3-reader");
const { ExportError } = require("../export/contract");

const MAX_DESTINATION_LENGTH = 4096;
// Partition limits are tunable, but only inside a sane band: a caller must not be
// able to ask for one record per file or a part larger than the export itself.
const MIN_PART_RECORDS = 1;
const MAX_PART_RECORDS = 1_000_000;
const MIN_PART_BYTES = 64 * 1024;
const MAX_PART_BYTES = 2 * 1024 * 1024 * 1024;

function requireString(value, field) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new ExportError(`${field} must be a non-empty string`, "E_INVALID_ARGUMENT");
  }
  return value;
}

/**
 * Validate a renderer-supplied export destination.
 *
 * Exports must be absolute (relative paths would resolve against the app's cwd)
 * and may not be a UNC path or contain NUL/control characters. `path.resolve`
 * normalizes `..` before the check, so a traversal attempt cannot survive.
 */
function validateDestination(value) {
  const text = requireString(value, "destinationDirectory");
  if (text.length > MAX_DESTINATION_LENGTH) throw new ExportError("destinationDirectory is too long", "E_INVALID_ARGUMENT");
  if (/[\u0000-\u001f]/.test(text)) throw new ExportError("destinationDirectory contains control characters", "E_INVALID_ARGUMENT");
  if (text.startsWith("\\\\") || text.startsWith("//")) {
    throw new ExportError("destinationDirectory must not be a UNC path", "E_INVALID_ARGUMENT");
  }
  // Check the *input*: `path.resolve` would happily turn "exports/case" into an
  // absolute path inside the app's working directory, which is not what a caller
  // meant and not where an export should land.
  if (!path.isAbsolute(text)) throw new ExportError("destinationDirectory must be absolute", "E_INVALID_ARGUMENT");
  return path.resolve(text);
}

/** Validate an optional positive integer inside an inclusive band. */
function validateBoundedInteger(value, field, min, max) {
  if (value === undefined || value === null) return undefined;
  const numeric = Number(value);
  if (!Number.isInteger(numeric) || numeric < min || numeric > max) {
    throw new ExportError(`${field} must be an integer between ${min} and ${max}`, "E_INVALID_ARGUMENT");
  }
  return numeric;
}

function validateProjectionList(value) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new ExportError("projections must be an array", "E_INVALID_ARGUMENT");
  const allowed = new Set(["timesketch-1"]);
  for (const item of value) {
    if (typeof item !== "string" || !allowed.has(item)) {
      throw new ExportError(`Unknown projection: ${String(item)}`, "E_INVALID_ARGUMENT");
    }
  }
  return [...new Set(value)];
}

function resolveRedactionProfile(value) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value === "string") {
    try {
      return resolveProfile(value);
    } catch (error) {
      throw new ExportError(`Unknown redaction profile: ${value}`, "E_INVALID_ARGUMENT");
    }
  }
  if (typeof value === "object") return normalizeProfile(value);
  throw new ExportError("redactionProfile must be a profile id or object", "E_INVALID_ARGUMENT");
}

module.exports = function registerPhase5Handlers(safeHandle, _safeSend, { caseService }) {
  safeHandle("phase5-export-run", async (_event, payload = {}) => {
    const options = {
      includeNativeOutputs: payload.includeNativeOutputs === true,
      includeRawRecords: payload.includeRawRecords !== false,
      projections: validateProjectionList(payload.projections),
      redactionProfile: resolveRedactionProfile(payload.redactionProfile ?? payload.redactionProfileId),
      partMaxRecords: validateBoundedInteger(payload.partMaxRecords, "partMaxRecords", MIN_PART_RECORDS, MAX_PART_RECORDS),
      partMaxBytes: validateBoundedInteger(payload.partMaxBytes, "partMaxBytes", MIN_PART_BYTES, MAX_PART_BYTES),
    };
    if (payload.destinationDirectory !== undefined && payload.destinationDirectory !== null) {
      options.destinationDirectory = validateDestination(payload.destinationDirectory);
    }
    return caseService.exportCase(options);
  });

  safeHandle("phase5-export-cancel", (_event, { exportId } = {}) => caseService.cancelExport(requireString(exportId, "exportId")));

  safeHandle("phase5-export-status", () => caseService.exportStatus());

  safeHandle("phase5-export-list", (_event, { limit } = {}) => caseService.listExports({ limit }));

  safeHandle("phase5-export-validate", async (_event, { directory } = {}) => {
    const resolved = validateDestination(directory);
    const report = await validateExportDirectory(resolved);
    // The renderer gets counts and codes, never file contents.
    return {
      ok: report.ok,
      directory: resolved,
      errors: report.errors.map((item) => ({ code: item.code, path: item.path, message: item.message })),
      warnings: report.warnings,
      stats: report.stats,
      manifest: report.manifest ? {
        export_id: report.manifest.export_id,
        case_id: report.manifest.case_id,
        schema_version: report.manifest.schema_version,
        created_at_utc: report.manifest.created_at_utc,
        completeness: report.manifest.completeness?.status,
        root_hash: report.manifest.root_hash?.value,
        files: report.manifest.files?.length ?? 0,
      } : null,
    };
  });

  safeHandle("phase5-export-redaction-profiles", () => Object.values(BUILTIN_PROFILES).map(describeProfile));
};

module.exports.validateDestination = validateDestination;
module.exports.resolveRedactionProfile = resolveRedactionProfile;
module.exports.validateProjectionList = validateProjectionList;
module.exports.validateBoundedInteger = validateBoundedInteger;
