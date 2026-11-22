const fs = require("fs");
const path = require("path");
const { uuidV7 } = require("./ids");
const { acquireWorkspaceLock } = require("./workspace-lock");
const { migrateMetadata } = require("../storage/metadata-migrations");
const { openSqlite, transaction } = require("../storage/sqlite");

const WORKSPACE_FORMAT_VERSION = 1;
const WORKSPACE_DIRS = ["evidence-manifest", "native-outputs", "native-imports", "logs", "scratch", "exports", "backups"];

function writeJsonAtomic(filePath, value) {
  const tempPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tempPath, `${JSON.stringify(value, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tempPath, filePath);
}

function validateManifest(manifest) {
  if (!manifest || typeof manifest !== "object") throw new Error("Invalid case manifest");
  if (manifest.format !== "flair.case" || manifest.workspace_format_version !== WORKSPACE_FORMAT_VERSION) {
    throw new Error(`Unsupported case workspace format: ${String(manifest.workspace_format_version)}`);
  }
  if (!/^[0-9a-f-]{36}$/i.test(manifest.case_id || "")) throw new Error("Invalid case ID");
  if (!String(manifest.name || "").trim()) throw new Error("Case name is required");
  return manifest;
}

function initializeCaseMetadata(dbPath, manifest) {
  migrateMetadata(dbPath);
  const db = openSqlite(dbPath);
  transaction(db, () => {
    db.prepare(`INSERT INTO cases(case_id, name, description, status, created_at_utc, updated_at_utc, default_timezone, workspace_format_version)
      VALUES (?, ?, ?, 'open', ?, ?, ?, ?)`)
      .run(manifest.case_id, manifest.name, manifest.description || null, manifest.created_at_utc, manifest.created_at_utc, manifest.default_timezone, manifest.workspace_format_version);
  });
  db.close();
}

function createCaseWorkspace({ parentDirectory, directoryName, name, description = null, defaultTimezone = "UTC" }) {
  const parent = path.resolve(parentDirectory);
  fs.mkdirSync(parent, { recursive: true });
  const safeDirectoryName = String(directoryName || name).trim().replace(/[<>:"/\\|?*\x00-\x1f]/g, "-").replace(/[. ]+$/g, "");
  if (!safeDirectoryName) throw new Error("A valid workspace directory name is required");
  const finalPath = path.join(parent, safeDirectoryName);
  if (fs.existsSync(finalPath)) throw new Error(`Workspace already exists: ${finalPath}`);
  const stagingPath = path.join(parent, `.${safeDirectoryName}.creating-${cryptoRandomSuffix()}`);
  const now = new Date().toISOString();
  const manifest = {
    format: "flair.case",
    workspace_format_version: WORKSPACE_FORMAT_VERSION,
    case_id: uuidV7(),
    name: String(name).trim(),
    description,
    default_timezone: defaultTimezone,
    created_at_utc: now,
  };
  try {
    fs.mkdirSync(stagingPath);
    for (const directory of WORKSPACE_DIRS) fs.mkdirSync(path.join(stagingPath, directory));
    writeJsonAtomic(path.join(stagingPath, "case.json"), manifest);
    initializeCaseMetadata(path.join(stagingPath, "metadata.sqlite"), manifest);
    fs.renameSync(stagingPath, finalPath);
    return { workspacePath: finalPath, manifest };
  } catch (error) {
    try { fs.rmSync(stagingPath, { recursive: true, force: true }); } catch {}
    throw error;
  }
}

function cryptoRandomSuffix() {
  return require("crypto").randomBytes(6).toString("hex");
}

function openCaseWorkspace(workspacePath) {
  const resolved = path.resolve(workspacePath);
  const manifest = validateManifest(JSON.parse(fs.readFileSync(path.join(resolved, "case.json"), "utf8")));
  const metadataPath = path.join(resolved, "metadata.sqlite");
  if (!fs.existsSync(metadataPath)) throw new Error("Case metadata.sqlite is missing");
  const lock = acquireWorkspaceLock(resolved);
  try {
    if (lock.mode === "read-write") migrateMetadata(metadataPath);
    {
      const db = openSqlite(metadataPath, { readonly: true });
    const row = db.prepare("SELECT case_id FROM cases LIMIT 1").get();
    db.close();
    if (row?.case_id !== manifest.case_id) throw new Error("Case manifest and metadata ID do not match");
    }
  } catch (error) {
    lock.release();
    throw error;
  }
  return { workspacePath: resolved, metadataPath, analyticsPath: path.join(resolved, "analytics.duckdb"), manifest, lock };
}

module.exports = { WORKSPACE_FORMAT_VERSION, createCaseWorkspace, openCaseWorkspace, validateManifest, writeJsonAtomic };
