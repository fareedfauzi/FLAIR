const fs = require("fs");
const path = require("path");
const { openSqlite } = require("../storage/sqlite");

const CATALOG_VERSION = 1;

class CaseCatalog {
  constructor(dbPath, { open = openSqlite } = {}) {
    this.dbPath = dbPath;
    try {
      this.db = open(dbPath);
      this.initialize();
    } catch (error) {
      try { this.db?.close(); } catch {}
      if (!fs.existsSync(dbPath)) throw error;
      const corruptPath = `${dbPath}.corrupt-${Date.now()}`;
      fs.renameSync(dbPath, corruptPath);
      for (const suffix of ["-wal", "-shm"]) {
        try { fs.renameSync(`${dbPath}${suffix}`, `${corruptPath}${suffix}`); } catch {}
      }
      this.db = open(dbPath);
      this.initialize();
      this.recoveredCatalogPath = corruptPath;
    }
  }

  initialize() {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS catalog_cases (
        case_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        workspace_path TEXT NOT NULL UNIQUE,
        last_opened_at TEXT,
        state TEXT NOT NULL,
        catalog_version INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS user_preferences (key TEXT PRIMARY KEY, value_json TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS trusted_tool_locations (tool_id TEXT NOT NULL, location TEXT NOT NULL, sha256 TEXT, PRIMARY KEY(tool_id, location));
    `);
  }

  upsertCase(entry) {
    this.db.prepare(`
      INSERT INTO catalog_cases(case_id, name, workspace_path, last_opened_at, state, catalog_version)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(case_id) DO UPDATE SET name=excluded.name, workspace_path=excluded.workspace_path,
        last_opened_at=excluded.last_opened_at, state=excluded.state, catalog_version=excluded.catalog_version
    `).run(entry.caseId, entry.name, path.resolve(entry.workspacePath), entry.lastOpenedAt || null, entry.state || "available", CATALOG_VERSION);
  }

  listCases() {
    return this.db.prepare("SELECT * FROM catalog_cases ORDER BY COALESCE(last_opened_at, '') DESC, name COLLATE NOCASE").all();
  }

  rebuildFromRoots(roots) {
    const discovered = [];
    for (const root of roots.map((value) => path.resolve(value))) {
      if (!fs.existsSync(root)) continue;
      const candidates = [root];
      for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
        if (entry.isDirectory() && !entry.isSymbolicLink()) candidates.push(path.join(root, entry.name));
      }
      for (const workspacePath of candidates) {
        const manifestPath = path.join(workspacePath, "case.json");
        try {
          const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
          if (!manifest.case_id || !manifest.name) continue;
          const item = { caseId: manifest.case_id, name: manifest.name, workspacePath, state: "available", lastOpenedAt: null };
          this.upsertCase(item);
          discovered.push(item);
        } catch {}
      }
    }
    return discovered;
  }

  close() { this.db.close(); }
}

module.exports = { CaseCatalog, CATALOG_VERSION };
