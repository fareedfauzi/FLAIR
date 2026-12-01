/**
 * Tests for the Phase 5 schema changes (P5-001/P5-002).
 *
 * Both migrations are additive so an existing v8/v2 workspace upgrades in place.
 * What matters is that the export ledger cannot record a completed export without
 * a manifest, and that any change to a case bumps its revision.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { DuckDBInstance } = require("@duckdb/node-api");

const { migrateMetadata, METADATA_MIGRATIONS } = require("../electron/storage/metadata-migrations");
const { migrateAnalytics, ANALYTICS_MIGRATIONS } = require("../electron/storage/analytics-migrations");
const { openSqlite } = require("../electron/storage/sqlite");

const CASE_ID = "11111111-1111-7111-8111-111111111111";
const EXPORT_ID = "22222222-2222-7222-8222-222222222222";

function tempDir(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p5-mig-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function openCase(t) {
  const root = tempDir(t);
  const dbPath = path.join(root, "metadata.sqlite");
  migrateMetadata(dbPath);
  const db = openSqlite(dbPath);
  t.after(() => { try { db.close(); } catch { /* ignore */ } });
  db.prepare(
    `INSERT INTO cases(case_id, name, status, created_at_utc, updated_at_utc, default_timezone, workspace_format_version)
     VALUES (?, 'Case', 'open', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 'UTC', 1)`,
  ).run(CASE_ID);
  return db;
}

test("metadata v9 adds the ledger, the revision column and three bump triggers", (t) => {
  const db = openCase(t);
  const version = db.prepare("SELECT MAX(version) AS v FROM schema_migrations").get().v;
  assert.equal(version, Math.max(...METADATA_MIGRATIONS.map((migration) => migration.version)));
  assert.ok(db.prepare("SELECT name FROM schema_migrations WHERE version = 9").get().name.includes("phase5"));

  const columns = db.prepare("PRAGMA table_info(cases)").all().map((column) => column.name);
  assert.ok(columns.includes("case_revision"));

  const triggers = db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'").all().map((row) => row.name);
  for (const trigger of ["cases_revision_on_audit", "cases_revision_on_analyst_revision", "cases_revision_on_export"]) {
    assert.ok(triggers.includes(trigger), `${trigger} must exist`);
  }
});

test("a completed export without a manifest is unrepresentable", (t) => {
  const db = openCase(t);
  const insert = db.prepare(
    `INSERT INTO export_snapshots(export_id, case_id, status, contract, schema_version, started_at_utc)
     VALUES (?, ?, ?, 'flair.stage3', '1.0.0', '2026-01-01T00:00:00.000Z')`,
  );

  assert.throws(() => insert.run(EXPORT_ID, CASE_ID, "completed"), /CHECK constraint failed/);

  // Running is fine: the manifest does not exist yet.
  insert.run(EXPORT_ID, CASE_ID, "running");
  db.prepare(
    `UPDATE export_snapshots SET status='completed', destination_path='/exports/x', manifest_sha256=?, root_hash=? WHERE export_id=?`,
  ).run("a".repeat(64), "b".repeat(64), EXPORT_ID);
  assert.equal(db.prepare("SELECT status FROM export_snapshots WHERE export_id = ?").get(EXPORT_ID).status, "completed");

  assert.throws(
    () => db.prepare("UPDATE export_snapshots SET status = 'unknown' WHERE export_id = ?").run(EXPORT_ID),
    /CHECK constraint failed/,
  );
});

test("audit, analyst and export writes each bump the case revision", (t) => {
  const db = openCase(t);
  const revision = () => db.prepare("SELECT case_revision FROM cases WHERE case_id = ?").get(CASE_ID).case_revision;
  assert.equal(revision(), 0);

  db.prepare(
    `INSERT INTO audit_events(audit_id, case_id, occurred_at_utc, action, entity_type, entity_id, details_json)
     VALUES ('a1', ?, '2026-01-01T00:00:00.000Z', 'case.open', 'case', ?, '{}')`,
  ).run(CASE_ID, CASE_ID);
  assert.equal(revision(), 1);

  db.prepare(
    `INSERT INTO analyst_revisions(revision_id, case_id, subject_type, subject_id, revision_number, snapshot_json, created_by, created_at_utc)
     VALUES ('r1', ?, 'note', 'n1', 1, '{}', 'analyst', '2026-01-01T00:00:00.000Z')`,
  ).run(CASE_ID);
  assert.equal(revision(), 2);

  db.prepare(
    `INSERT INTO export_snapshots(export_id, case_id, status, contract, schema_version, started_at_utc)
     VALUES (?, ?, 'running', 'flair.stage3', '1.0.0', '2026-01-01T00:00:00.000Z')`,
  ).run(EXPORT_ID, CASE_ID);
  assert.equal(revision(), 3);
});

test("the ledger index supports the case listing query", (t) => {
  const db = openCase(t);
  const plan = db.prepare("EXPLAIN QUERY PLAN SELECT * FROM export_snapshots WHERE case_id = ? ORDER BY started_at_utc DESC").all(CASE_ID);
  assert.match(JSON.stringify(plan), /export_snapshots_case_idx/);
});

test("analytics v3 adds the case_state revision counter", async (t) => {
  const instance = await DuckDBInstance.create(":memory:");
  const connection = await instance.connect();
  await migrateAnalytics(connection);

  const versions = ANALYTICS_MIGRATIONS.map((migration) => migration.version);
  assert.equal(Math.max(...versions), versions.length, "analytics migrations stay contiguous");
  assert.ok(versions.includes(3), "the case_state migration is still applied");
  const applied = (await connection.runAndReadAll("SELECT version, name FROM flair_schema_migrations ORDER BY version")).getRowObjects();
  assert.deepEqual(applied.map((row) => Number(row.version)), versions);
  assert.match(String(applied.find((row) => Number(row.version) === 3).name), /phase5/);
  assert.ok(applied.some((row) => Number(row.version) === 4), "the ingest staging migration is applied too");

  await connection.run(
    "INSERT INTO case_state(case_id, revision, updated_at_utc) VALUES (?, 1, current_timestamp)",
    [CASE_ID],
  );
  await connection.run(
    `INSERT INTO case_state(case_id, revision, updated_at_utc) VALUES (?, 1, current_timestamp)
     ON CONFLICT(case_id) DO UPDATE SET revision = case_state.revision + 1`,
    [CASE_ID],
  );
  const rows = (await connection.runAndReadAll("SELECT revision FROM case_state WHERE case_id = ?", [CASE_ID])).getRowObjects();
  assert.equal(Number(rows[0].revision), 2);
});

test("analytics refuses a schema newer than the code supports", async () => {
  const instance = await DuckDBInstance.create(":memory:");
  const connection = await instance.connect();
  await migrateAnalytics(connection);
  await connection.run("INSERT INTO flair_schema_migrations(version, name, applied_at_utc) VALUES (99, 'future', current_timestamp)");
  await assert.rejects(() => migrateAnalytics(connection), /newer than supported/);
});

test("migrations are idempotent: re-running applies nothing", async () => {
  const instance = await DuckDBInstance.create(":memory:");
  const connection = await instance.connect();
  await migrateAnalytics(connection);
  await migrateAnalytics(connection);
  const applied = (await connection.runAndReadAll("SELECT COUNT(*) AS n FROM flair_schema_migrations")).getRowObjects()[0];
  assert.equal(Number(applied.n), ANALYTICS_MIGRATIONS.length);
});
