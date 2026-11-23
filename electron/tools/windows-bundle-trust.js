const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const WINDOWS_BUNDLE_SCHEMA = "flair.windows-bundle/1.0.0";
const SUPPORTED_ARCHES = new Set(["x64", "arm64"]);
const MAX_MANIFEST_BYTES = 1024 * 1024;

function normalizeRelativePath(value) {
  if (typeof value !== "string" || !value.trim()) throw new Error("Windows bundle file path is required");
  const normalized = value.replaceAll("\\", "/");
  if (path.posix.isAbsolute(normalized) || normalized.split("/").some((part) => !part || part === "." || part === "..")) {
    throw new Error(`Unsafe Windows bundle file path: ${value}`);
  }
  return normalized;
}

function loadWindowsBundleManifest(manifestPath, { expectedArch = process.arch } = {}) {
  if (typeof manifestPath !== "string" || !path.isAbsolute(manifestPath)) throw new Error("Windows bundle manifest path must be absolute");
  const resolved = path.resolve(manifestPath);
  const stat = fs.lstatSync(resolved);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error("Windows bundle manifest must be a regular file, not a symbolic link");
  if (stat.size > MAX_MANIFEST_BYTES) throw new Error("Windows bundle manifest is too large");
  const manifest = JSON.parse(fs.readFileSync(resolved, "utf8"));
  if (manifest.schema !== WINDOWS_BUNDLE_SCHEMA) throw new Error(`Unsupported Windows bundle manifest: ${manifest.schema || "missing"}`);
  if (!SUPPORTED_ARCHES.has(manifest.arch) || manifest.arch !== expectedArch) throw new Error(`Windows bundle architecture mismatch: ${manifest.arch || "missing"}`);
  if (typeof manifest.sourceRevision !== "string" || !/^[a-f0-9]{7,64}$/i.test(manifest.sourceRevision)) throw new Error("Windows bundle source revision is required");
  if (!Array.isArray(manifest.files) || !manifest.files.length || manifest.files.length > 10_000) throw new Error("Windows bundle manifest requires a bounded file inventory");
  const ids = new Set();
  const files = manifest.files.map((item) => {
    if (typeof item?.id !== "string" || !/^[a-z0-9]+(?:[.-][a-z0-9]+)+$/.test(item.id)) throw new Error("Windows bundle file ID is invalid");
    if (ids.has(item.id)) throw new Error(`Duplicate Windows bundle file ID: ${item.id}`);
    ids.add(item.id);
    const relativePath = normalizeRelativePath(item.path);
    if (!/^[a-f0-9]{64}$/.test(item.sha256 || "")) throw new Error(`Windows bundle SHA-256 is invalid: ${item.id}`);
    return Object.freeze({ id: item.id, relativePath, sha256: item.sha256, role: item.role || null });
  });
  return Object.freeze({ schema: manifest.schema, arch: manifest.arch, sourceRevision: manifest.sourceRevision, files: Object.freeze(files), manifestPath: resolved });
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  try {
    for (;;) {
      const count = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (!count) break;
      hash.update(buffer.subarray(0, count));
    }
  } finally { fs.closeSync(fd); }
  return hash.digest("hex");
}

function verifyWindowsBundleFile(resourcesRoot, manifest, fileId) {
  if (typeof resourcesRoot !== "string" || !path.isAbsolute(resourcesRoot)) throw new Error("Windows resources root must be absolute");
  const root = path.resolve(resourcesRoot);
  const rootStat = fs.lstatSync(root);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw new Error("Windows resources root must be a real directory");
  const entry = manifest?.files?.find((item) => item.id === fileId);
  if (!entry) throw new Error(`Windows bundle file is not approved: ${fileId}`);
  const absolutePath = path.resolve(root, ...entry.relativePath.split("/"));
  const relativeCheck = path.relative(root, absolutePath);
  if (relativeCheck.startsWith("..") || path.isAbsolute(relativeCheck)) throw new Error("Windows bundle file escapes resources root");
  const stat = fs.lstatSync(absolutePath);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`Windows bundle file must be regular: ${fileId}`);
  const actualSha256 = sha256File(absolutePath);
  if (actualSha256 !== entry.sha256) throw new Error(`Windows bundle SHA-256 mismatch: ${fileId}`);
  return Object.freeze({ ...entry, absolutePath, actualSha256, sourceRevision: manifest.sourceRevision, arch: manifest.arch });
}

function resolveTrustedJobHost(resourcesRoot, manifest) {
  return verifyWindowsBundleFile(resourcesRoot, manifest, "flair.job-host");
}

module.exports = { WINDOWS_BUNDLE_SCHEMA, loadWindowsBundleManifest, verifyWindowsBundleFile, resolveTrustedJobHost };
