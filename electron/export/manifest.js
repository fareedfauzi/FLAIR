/**
 * electron/export/manifest.js — manifest, checksums and root hash.
 *
 * Definitions used by both the exporter and the reference reader (§9.3):
 *  - `manifest.files[]` lists every payload file (data, case, processing,
 *    analyst, native, interoperability, schemas). It never lists manifest.json
 *    or checksums.sha256, because those two describe the rest.
 *  - `checksums.sha256` contains every file except itself, sorted by normalized
 *    relative path, one `<sha256>  <path>` line per file.
 *  - `root_hash.value` = SHA-256 over the same sorted lines (each ending in LF).
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { CONTRACT, SCHEMA_VERSION, ExportError, MEDIA_TYPE_JSON, normalizeRelPath } = require("./contract");
const { writeFileHashed } = require("./partition-writer");

const MANIFEST_FILE = "manifest.json";
const CHECKSUMS_FILE = "checksums.sha256";

function sortedFiles(files) {
  return [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

function checksumText(files) {
  const lines = sortedFiles(files).map((file) => `${file.sha256}  ${normalizeRelPath(file.path)}`);
  return lines.length === 0 ? "" : `${lines.join("\n")}\n`;
}

function computeRootHash(files) {
  const text = checksumText(files);
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function buildManifest({
  exportId,
  caseId,
  createdAtUtc,
  createdBy = null,
  generator,
  snapshot,
  options,
  completeness,
  files,
  nativeOutputs = [],
  interoperability = [],
}) {
  return {
    contract: CONTRACT,
    schema_version: SCHEMA_VERSION,
    export_id: exportId,
    case_id: caseId,
    created_at_utc: createdAtUtc,
    created_by: createdBy,
    generator: {
      name: generator?.name || "FLAIR",
      version: generator?.version || "0.0.0",
      build_sha256: generator?.buildSha256 ?? null,
    },
    snapshot,
    options: {
      include_native_outputs: !!options?.includeNativeOutputs,
      include_raw_records: options?.includeRawRecords !== false,
      redaction_profile: options?.redactionProfile ?? null,
      compression: "none",
      projections: options?.projections ?? [],
      part_max_records: options?.partMaxRecords,
      part_max_bytes: options?.partMaxBytes,
    },
    completeness,
    files: sortedFiles(files).map((file) => ({
      path: normalizeRelPath(file.path),
      media_type: file.media_type || MEDIA_TYPE_JSON,
      schema: file.schema ?? null,
      records: file.records ?? null,
      bytes: file.bytes,
      sha256: file.sha256,
      first_id: file.first_id ?? null,
      last_id: file.last_id ?? null,
      timestamp_min: file.timestamp_min ?? null,
      timestamp_max: file.timestamp_max ?? null,
    })),
    native_outputs: nativeOutputs,
    interoperability,
    root_hash: { algorithm: "sha256-merkle-v1", value: computeRootHash(files) },
  };
}

function fsyncDirectory(directory) {
  let fd = null;
  try {
    fd = fs.openSync(directory, "r");
    fs.fsyncSync(fd);
  } catch {
    // Not supported on every platform/filesystem; the file fsyncs still happened.
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

/**
 * Write manifest.json then checksums.sha256.
 *
 * The manifest is written first and the checksum file second so a reader that
 * finds a checksums file always has a manifest to check it against. Neither file
 * is written until every payload file is on disk and fsynced.
 */
function writeManifestAndChecksums({ root, manifest }) {
  const absoluteRoot = path.resolve(root);
  const manifestText = `${JSON.stringify(manifest, null, 2)}\n`;
  const manifestPath = path.join(absoluteRoot, MANIFEST_FILE);
  const fd = fs.openSync(manifestPath, "w", 0o644);
  try {
    const buffer = Buffer.from(manifestText, "utf8");
    let offset = 0;
    while (offset < buffer.length) offset += fs.writeSync(fd, buffer, offset, buffer.length - offset);
    try { fs.fsyncSync(fd); } catch { /* best effort */ }
  } finally {
    fs.closeSync(fd);
  }
  const manifestSha256 = crypto.createHash("sha256").update(manifestText, "utf8").digest("hex");

  const withManifest = [...manifest.files, {
    path: MANIFEST_FILE,
    media_type: MEDIA_TYPE_JSON,
    bytes: Buffer.byteLength(manifestText, "utf8"),
    sha256: manifestSha256,
  }];
  const written = writeFileHashed({ root: absoluteRoot, relativePath: CHECKSUMS_FILE, content: checksumText(withManifest) });
  fsyncDirectory(absoluteRoot);
  return {
    manifestSha256,
    checksumsByteCount: written.bytes,
    rootHash: manifest.root_hash.value,
    fileCount: manifest.files.length,
  };
}

/** Atomically move a finished temporary directory into place. */
function finalizeDirectory({ tempDirectory, finalDirectory }) {
  const temp = path.resolve(tempDirectory);
  const final = path.resolve(finalDirectory);
  if (!fs.existsSync(temp)) throw new ExportError(`Temporary export directory is missing: ${temp}`, "E_EXPORT_TEMP");
  if (fs.existsSync(final)) throw new ExportError(`Export destination already exists: ${final}`, "E_EXPORT_DEST");
  fs.renameSync(temp, final);
  fsyncDirectory(path.dirname(final));
  return final;
}

module.exports = {
  MANIFEST_FILE,
  CHECKSUMS_FILE,
  checksumText,
  computeRootHash,
  buildManifest,
  writeManifestAndChecksums,
  finalizeDirectory,
  fsyncDirectory,
};
