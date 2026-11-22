const path = require("path");
const fs = require("fs");

function loadSqliteDriver() {
  try {
    const BetterSqlite3 = require("better-sqlite3");
    return { kind: "better-sqlite3", open: (filePath, options) => new BetterSqlite3(filePath, options) };
  } catch (error) {
    try {
      const { DatabaseSync } = require("node:sqlite");
      return {
        kind: "node:sqlite",
        open: (filePath, options = {}) => new DatabaseSync(filePath, {
          open: true,
          readOnly: Boolean(options.readonly),
        }),
      };
    } catch {
      throw error;
    }
  }
}

function openSqlite(filePath, options = {}) {
  if (filePath !== ":memory:" && !options.readonly) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
  }
  const driver = options.driver || loadSqliteDriver();
  const db = driver.open(filePath, options);
  if (!options.readonly) {
    db.exec("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
  }
  return db;
}

function transaction(db, fn) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const value = fn();
    db.exec("COMMIT");
    return value;
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch {}
    throw error;
  }
}

module.exports = { loadSqliteDriver, openSqlite, transaction };
