const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const MANIFEST_SCHEMA = "flair.memprocfs-package/1.0.0";
const QUALIFIED_VERSION = "5.19";
const QUALIFIED_RELEASE_TAG = "v5.19";
const QUALIFIED_PLATFORM = "win32-x64";
const APPROVED_LICENCE_STATES = new Set(["approved-external", "approved-bundled"]);
const MAX_PACKAGE_FILES = 10_000;
const MAX_PAGEFILES = 8;
const PE_FILE_PATTERN = /\.(?:exe|dll|sys)$/i;
const SIGNATURE_POLICIES = new Set(["valid", "reviewed-unsigned"]);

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
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function normalizeRelativeFile(value) {
  if (typeof value !== "string" || !value.trim()) throw new Error("Package file path must be a non-empty string");
  const normalized = value.replaceAll("\\", "/");
  if (path.posix.isAbsolute(normalized) || normalized.split("/").some((part) => !part || part === "." || part === "..")) {
    throw new Error(`Unsafe package file path: ${value}`);
  }
  return normalized;
}

function enumeratePackageFiles(root) {
  const files = [];
  const visit = (directory) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const absolute = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) throw new Error(`MemProcFS package may not contain symbolic links: ${absolute}`);
      if (entry.isDirectory()) visit(absolute);
      else if (entry.isFile()) files.push(path.relative(root, absolute).replaceAll("\\", "/"));
      else throw new Error(`Unsupported package entry: ${absolute}`);
      if (files.length > MAX_PACKAGE_FILES) throw new Error(`MemProcFS package exceeds ${MAX_PACKAGE_FILES} files`);
    }
  };
  visit(root);
  return files.sort((a, b) => a.localeCompare(b));
}

function validateMemProcFsPackage(packageRoot, manifest) {
  const root = path.resolve(packageRoot);
  const rootStat = fs.lstatSync(root);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw new Error("MemProcFS package root must be a real directory");
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) throw new Error("MemProcFS package manifest is required");
  if (manifest.schema !== MANIFEST_SCHEMA) throw new Error(`Unsupported MemProcFS package manifest: ${manifest.schema || "missing"}`);
  if (manifest.version !== QUALIFIED_VERSION || manifest.releaseTag !== QUALIFIED_RELEASE_TAG || manifest.platform !== QUALIFIED_PLATFORM) {
    throw new Error(`MemProcFS package must be ${QUALIFIED_RELEASE_TAG} for ${QUALIFIED_PLATFORM}`);
  }
  if (!APPROVED_LICENCE_STATES.has(manifest.licenceReview?.status)) {
    throw new Error("MemProcFS licence/redistribution review is not approved for execution");
  }
  if (!Array.isArray(manifest.files) || !manifest.files.length || manifest.files.length > MAX_PACKAGE_FILES) {
    throw new Error("MemProcFS package manifest requires a bounded file inventory");
  }

  const expected = new Map();
  for (const item of manifest.files) {
    const relativePath = normalizeRelativeFile(item?.path);
    const key = relativePath.toLowerCase();
    if (expected.has(key)) throw new Error(`Duplicate package file: ${relativePath}`);
    if (!/^[a-f0-9]{64}$/.test(item?.sha256 || "")) throw new Error(`Invalid SHA-256 for package file: ${relativePath}`);
    let authenticodePolicy = null;
    if (PE_FILE_PATTERN.test(relativePath)) {
      const requiredState = item.authenticodePolicy?.requiredState;
      if (!SIGNATURE_POLICIES.has(requiredState)) throw new Error(`Authenticode policy is required for package file: ${relativePath}`);
      if (requiredState === "reviewed-unsigned" && (typeof item.authenticodePolicy?.reviewId !== "string" || !item.authenticodePolicy.reviewId.trim())) {
        throw new Error(`Reviewed unsigned package file requires a review ID: ${relativePath}`);
      }
      authenticodePolicy = { requiredState, reviewId: item.authenticodePolicy.reviewId || null };
    }
    expected.set(key, { relativePath, sha256: item.sha256, authenticodePolicy });
  }
  if (!expected.has("memprocfs.exe")) throw new Error("MemProcFS.exe is missing from the approved package inventory");

  const actual = enumeratePackageFiles(root);
  if (actual.length !== expected.size) throw new Error("MemProcFS package file inventory does not match the approved manifest");
  for (const relativePath of actual) {
    const approved = expected.get(relativePath.toLowerCase());
    if (!approved) throw new Error(`Unapproved file in MemProcFS package: ${relativePath}`);
    const absolute = path.resolve(root, ...relativePath.split("/"));
    const relativeCheck = path.relative(root, absolute);
    if (relativeCheck.startsWith("..") || path.isAbsolute(relativeCheck)) throw new Error(`Package file escapes root: ${relativePath}`);
    const stat = fs.lstatSync(absolute);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`Package entry is not a regular file: ${relativePath}`);
    const digest = sha256File(absolute);
    if (digest !== approved.sha256) throw new Error(`SHA-256 mismatch for MemProcFS package file: ${relativePath}`);
  }

  return Object.freeze({
    root,
    executablePath: path.join(root, expected.get("memprocfs.exe").relativePath),
    version: manifest.version,
    releaseTag: manifest.releaseTag,
    platform: manifest.platform,
    licenceStatus: manifest.licenceReview.status,
    files: actual.map((relativePath) => {
      const approved = expected.get(relativePath.toLowerCase());
      return Object.freeze({ relativePath, sha256: approved.sha256, authenticodePolicy: approved.authenticodePolicy });
    }),
  });
}

async function qualifyMemProcFsPackage(packageRoot, manifest, verifySignature) {
  const packageInfo = validateMemProcFsPackage(packageRoot, manifest);
  if (typeof verifySignature !== "function") throw new Error("MemProcFS package qualification requires an Authenticode verifier");
  const signatures = [];
  for (const file of packageInfo.files) {
    if (!file.authenticodePolicy) continue;
    const absolutePath = path.join(packageInfo.root, ...file.relativePath.split("/"));
    const report = await verifySignature(absolutePath);
    if (!report || !new Set(["valid", "unsigned", "invalid"]).has(report.status)) throw new Error(`Invalid Authenticode report for ${file.relativePath}`);
    if (report.targetSha256 !== file.sha256) throw new Error(`Authenticode target hash changed during qualification: ${file.relativePath}`);
    if (report.status === "invalid") throw new Error(`Invalid Authenticode signature for MemProcFS package file: ${file.relativePath}`);
    if (file.authenticodePolicy.requiredState === "valid" && report.status !== "valid") {
      throw new Error(`Valid Authenticode signature required for MemProcFS package file: ${file.relativePath}`);
    }
    if (file.authenticodePolicy.requiredState === "reviewed-unsigned" && report.status !== "unsigned") {
      throw new Error(`Reviewed-unsigned policy does not match observed signature for: ${file.relativePath}`);
    }
    signatures.push(Object.freeze({
      relativePath: file.relativePath,
      sha256: file.sha256,
      status: report.status,
      trustStatus: report.trustStatus,
      policy: file.authenticodePolicy.requiredState,
      reviewId: file.authenticodePolicy.reviewId,
    }));
  }
  return Object.freeze({ ...packageInfo, signatures: Object.freeze(signatures) });
}

function requireAbsoluteRegularFile(value, label) {
  if (typeof value !== "string" || !path.isAbsolute(value)) throw new Error(`${label} must be an absolute path`);
  const resolved = path.resolve(value);
  const stat = fs.lstatSync(resolved);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`${label} must be a regular file, not a symbolic link`);
  return resolved;
}

function buildMemProcFsArgs({ imagePath, pagefilePaths = [], mountLetter, logPath }) {
  const image = requireAbsoluteRegularFile(imagePath, "Memory image");
  if (!Array.isArray(pagefilePaths) || pagefilePaths.length > MAX_PAGEFILES) throw new Error(`MemProcFS supports at most ${MAX_PAGEFILES} pagefiles in FLAIR`);
  const pagefiles = pagefilePaths.map((item, index) => requireAbsoluteRegularFile(item, `Pagefile ${index}`));
  if (new Set(pagefiles.map((item) => item.toLowerCase())).size !== pagefiles.length) throw new Error("Duplicate pagefile paths are not allowed");
  const mount = String(mountLetter || "").toUpperCase();
  if (!/^[D-Z]$/.test(mount)) throw new Error("MemProcFS mount letter must be one letter from D through Z");
  if (typeof logPath !== "string" || !path.isAbsolute(logPath)) throw new Error("MemProcFS log path must be absolute");

  const args = [
    "-device", image,
    "-mount", mount,
    "-forensic", "4",
    "-disable-symbolserver",
    "-disable-python",
    "-disable-yara",
    "-logfile", path.resolve(logPath),
    "-loglevel", "fflush,f:3",
  ];
  pagefiles.forEach((pagefile, index) => args.push(`-pagefile${index}`, pagefile));
  return Object.freeze(args);
}

async function createMemProcFsRunPlan({ packageRoot, packageManifest, imagePath, pagefilePaths, mountLetter, outputRoot, jobHostPath, verifySignature }) {
  const packageInfo = await qualifyMemProcFsPackage(packageRoot, packageManifest, verifySignature);
  if (typeof outputRoot !== "string" || !path.isAbsolute(outputRoot)) throw new Error("MemProcFS output root must be absolute");
  if (typeof jobHostPath !== "string" || !path.isAbsolute(jobHostPath)) throw new Error("MemProcFS requires an absolute Windows Job Object host path");
  const resolvedJobHost = path.resolve(jobHostPath);
  const jobHostStat = fs.lstatSync(resolvedJobHost);
  if (!jobHostStat.isFile() || jobHostStat.isSymbolicLink()) throw new Error("MemProcFS Windows Job Object host must be a regular file, not a symbolic link");
  const resolvedOutput = path.resolve(outputRoot);
  fs.mkdirSync(resolvedOutput, { recursive: true });
  const args = buildMemProcFsArgs({ imagePath, pagefilePaths, mountLetter, logPath: path.join(resolvedOutput, "memprocfs.log") });
  return Object.freeze({
    executable: packageInfo.executablePath,
    args,
    cwd: resolvedOutput,
    network: false,
    shell: false,
    containment: "windows-job",
    jobHostPath: resolvedJobHost,
    packageInfo,
  });
}

module.exports = {
  MANIFEST_SCHEMA,
  QUALIFIED_VERSION,
  QUALIFIED_RELEASE_TAG,
  QUALIFIED_PLATFORM,
  validateMemProcFsPackage,
  qualifyMemProcFsPackage,
  buildMemProcFsArgs,
  createMemProcFsRunPlan,
};
