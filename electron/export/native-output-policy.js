/**
 * electron/export/native-output-policy.js — P5-006.
 *
 * Native tool output is catalogued in the manifest *always*, even when policy
 * excludes the bytes (§9.7). Excluded entries keep their catalog SHA-256 and a
 * reason, so a consumer can still identify the artifact.
 *
 * Copying is defensive: every destination path is rebuilt from sanitized
 * segments, Windows device names and alternate-data-stream colons are neutralized,
 * and the final resolved path must stay inside the export's `native/` root.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { ExportError } = require("./contract");
const { isPathInside } = require("../utils/path-authorizer");
const { hashFileReadOnly } = require("../evidence/hash-service");

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;
const MAX_SEGMENT_LENGTH = 120;

class NativeOutputPolicyError extends ExportError {
  constructor(message) {
    super(message, "E_NATIVE_OUTPUT_POLICY");
    this.name = "NativeOutputPolicyError";
  }
}

/** Make one path segment safe to place under an export root on Windows and POSIX. */
function sanitizeSegment(segment) {
  let text = String(segment ?? "");
  if (!text || text === "." || text === "..") throw new NativeOutputPolicyError(`Invalid path segment: ${JSON.stringify(segment)}`);
  // Strip drive letters / stream names / reserved characters, then re-check.
  text = text.replace(/[<>:"|?*\\/\x00-\x1f]/g, "_");
  text = text.replace(/[. ]+$/g, "");
  if (!text) throw new NativeOutputPolicyError(`Path segment became empty after sanitizing: ${JSON.stringify(segment)}`);
  if (WINDOWS_RESERVED.test(text)) text = `_${text}`;
  if (text.length > MAX_SEGMENT_LENGTH) {
    const ext = path.extname(text).slice(0, 16);
    text = `${text.slice(0, MAX_SEGMENT_LENGTH - ext.length)}${ext}`;
  }
  return text;
}

/**
 * Sanitize a stored relative path (for example `native-outputs/<job>/<attempt>/file`).
 * Absolute paths, drive letters, UNC prefixes and `..` are rejected rather than
 * silently rewritten, because they indicate a corrupted catalog row.
 */
function sanitizeNativeRelativePath(relativePath) {
  const text = String(relativePath ?? "").trim();
  if (!text) throw new NativeOutputPolicyError("Native output path is empty");
  if (/^[A-Za-z]:/.test(text) || text.startsWith("\\\\") || text.startsWith("//") || text.startsWith("/")) {
    throw new NativeOutputPolicyError(`Native output path must be relative: ${text}`);
  }
  const segments = text.replaceAll("\\", "/").split("/").filter((segment) => segment !== "" && segment !== ".");
  if (segments.length === 0) throw new NativeOutputPolicyError(`Native output path is empty: ${text}`);
  if (segments.some((segment) => segment === "..")) throw new NativeOutputPolicyError(`Native output path escapes its root: ${text}`);
  return segments.map(sanitizeSegment).join("/");
}

function destinationFor(row, attemptId) {
  const safeRelative = sanitizeNativeRelativePath(row.relative_path);
  const jobSegment = sanitizeSegment(row.job_id || "unknown-job");
  const attemptSegment = sanitizeSegment(attemptId || row.attempt_id || "unknown-attempt");
  // Keep the original relative tail but never let it reintroduce the job/attempt
  // prefix twice: the archive layout is native/<job>/<attempt>/<tail>.
  const tail = safeRelative.startsWith("native-outputs/") ? safeRelative.slice("native-outputs/".length) : safeRelative;
  const parts = tail.split("/");
  const trimmed = parts.length > 2 && parts[0] === row.job_id ? parts.slice(2) : parts;
  return ["native", jobSegment, attemptSegment, ...trimmed].join("/");
}

/**
 * Decide what happens to every catalogued native output.
 *
 * @param {object} options
 * @param {Array<object>} options.rows native_outputs rows
 * @param {string} options.workspacePath case workspace root
 * @param {boolean} [options.includeBytes] policy switch
 * @param {number} [options.maxFileBytes]
 * @param {number} [options.maxTotalBytes]
 */
function planNativeOutputs({ rows = [], workspacePath, includeBytes = false, maxFileBytes = 512 * 1024 * 1024, maxTotalBytes = 8 * 1024 * 1024 * 1024 }) {
  const entries = [];
  const warnings = [];
  let plannedBytes = 0;

  for (const row of rows) {
    const entry = {
      native_output_id: row.native_output_id,
      job_id: row.job_id ?? null,
      relative_path: row.relative_path ?? null,
      export_path: null,
      media_type: row.media_type ?? null,
      bytes: typeof row.size_bytes === "bigint" ? Number(row.size_bytes) : row.size_bytes ?? null,
      sha256: row.sha256,
      included: false,
      reason: null,
    };
    if (!includeBytes) {
      entry.reason = "policy-excluded";
      entries.push(entry);
      continue;
    }
    let destination;
    try {
      destination = destinationFor(row, row.attempt_id);
    } catch (error) {
      entry.reason = "invalid-path";
      warnings.push(`Native output ${row.native_output_id} has an unsafe path and was not copied: ${error.message}`);
      entries.push(entry);
      continue;
    }
    const sourcePath = path.resolve(workspacePath, row.relative_path);
    if (!isPathInside(sourcePath, path.resolve(workspacePath, "native-outputs"))) {
      entry.reason = "invalid-path";
      warnings.push(`Native output ${row.native_output_id} resolves outside native-outputs; not copied.`);
      entries.push(entry);
      continue;
    }
    if (!fs.existsSync(sourcePath)) {
      entry.reason = "missing";
      warnings.push(`Native output ${row.native_output_id} is catalogued but the file is missing.`);
      entries.push(entry);
      continue;
    }
    const size = fs.statSync(sourcePath).size;
    if (size > maxFileBytes) {
      entry.reason = "oversize";
      warnings.push(`Native output ${row.native_output_id} exceeds the per-file export limit and was not copied.`);
      entries.push(entry);
      continue;
    }
    if (plannedBytes + size > maxTotalBytes) {
      entry.reason = "total-budget";
      warnings.push(`Native output ${row.native_output_id} was not copied because the native output budget was exhausted.`);
      entries.push(entry);
      continue;
    }
    plannedBytes += size;
    entry.included = true;
    entry.export_path = destination;
    entry.bytes = size;
    entries.push(entry);
  }

  return { entries, warnings, plannedBytes };
}

/** Copy the included entries, verifying each file against its catalog hash. */
async function copyPlannedNativeOutputs({ plan, workspacePath, exportRoot }) {
  const files = [];
  const warnings = [...plan.warnings];
  const nativeRoot = path.resolve(exportRoot, "native");
  for (const entry of plan.entries) {
    if (!entry.included) continue;
    const sourcePath = path.resolve(workspacePath, entry.relative_path);
    const destination = path.resolve(exportRoot, entry.export_path);
    if (!isPathInside(destination, nativeRoot)) {
      throw new NativeOutputPolicyError(`Native output destination escaped native/: ${entry.export_path}`);
    }
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    fs.copyFileSync(sourcePath, destination);
    const copied = await hashFileReadOnly(destination);
    if (copied.digestHex !== entry.sha256) {
      fs.rmSync(destination, { force: true });
      entry.included = false;
      entry.reason = "hash-mismatch";
      entry.export_path = null;
      warnings.push(`Native output ${entry.native_output_id} failed its catalog hash check and was removed from the export.`);
      continue;
    }
    files.push({
      path: entry.export_path,
      media_type: entry.media_type || "application/octet-stream",
      schema: null,
      bytes: copied.sizeBytes,
      sha256: copied.digestHex,
    });
  }
  return { files, warnings };
}

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

module.exports = {
  NativeOutputPolicyError,
  sanitizeSegment,
  sanitizeNativeRelativePath,
  destinationFor,
  planNativeOutputs,
  copyPlannedNativeOutputs,
  sha256File,
};
