const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { createCaseWorkspace } = require("../electron/cases/workspace");
const { openSqlite } = require("../electron/storage/sqlite");
const { EvidenceRepository } = require("../electron/evidence/evidence-repository");
const {
  ScannerResultImporter, inspectScannerSource, normalizeTimestamp, suggestMapping,
} = require("../electron/imports/scanner-result-importer");
const { SUPPORTED_PLASO_FORMATS, validatePlasoFile } = require("../electron/parsers/plaso");

function scannerFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p3-"));
  const created = createCaseWorkspace({ parentDirectory: root, directoryName: "case", name: "Phase 3" });
  const db = openSqlite(path.join(created.workspacePath, "metadata.sqlite"));
  const evidence = new EvidenceRepository(db);
  const collectionId = evidence.createCollection({ caseId: created.manifest.case_id, name: "Scanner fixtures" });
  t.after(() => { try { db.close(); } catch {} try { fs.rmSync(root, { recursive: true, force: true }); } catch {} });
  return { root, created, db, evidence, collectionId };
}

test("scanner inspection suggests canonical mappings without discarding fields", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p3-inspect-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const file = path.join(root, "thor.csv");
  fs.writeFileSync(file, "Timestamp,Severity,Rule,Host,OpaqueVendorField\n2026-11-22T03:00:00Z,HIGH,Suspicious File,HOST-1,retain-me\n", "utf8");
  const result = await inspectScannerSource(file);
  assert.equal(result.format, "csv");
  assert.deepEqual(result.suggestedMapping, { timestamp: "Timestamp", severity: "Severity", title: "Rule" });
  assert.equal(result.samples[0].OpaqueVendorField, "retain-me");
  assert.deepEqual(suggestMapping(["event_id", "description"]), { sourceRecordKey: "event_id", message: "description" });
});

test("scanner importer preserves source, provenance, unmapped data and idempotency", async (t) => {
  const { root, created, db, evidence, collectionId } = scannerFixture(t);
  const file = path.join(root, "results.jsonl");
  fs.writeFileSync(file, [
    JSON.stringify({ id: "A-1", timestamp: "2026-11-22T03:00:00+08:00", level: "warning", title: "Hit", detail: "explain", vendor: { score: 91 } }),
    "{bad-json",
    JSON.stringify({ id: "A-2", timestamp: "11/22/2026 03:00", level: "custom", title: "Ambiguous time", extra: true }),
  ].join("\n") + "\n", "utf8");
  const evidenceId = evidence.addItem({ collectionId, artifactType: "scanner-result", originalPath: file });
  const importer = new ScannerResultImporter({ db, caseId: created.manifest.case_id, workspacePath: created.workspacePath });
  const mapping = { sourceRecordKey: "id", timestamp: "timestamp", severity: "level", title: "title", message: "detail" };
  const result = await importer.importFile({ filePath: file, evidenceId, toolName: "Fixture Scanner", format: "jsonl", mapping });
  assert.equal(result.recordCount, 2);
  assert.equal(result.malformedCount, 1);
  const preserved = path.join(created.workspacePath, result.preservedRelativePath);
  assert.equal(fs.existsSync(preserved), true);
  assert.equal(fs.readFileSync(preserved, "utf8"), fs.readFileSync(file, "utf8"));
  const records = importer.listRecords(result.scannerImportId);
  assert.equal(records[0].timestamp_utc, "2026-11-21T19:00:00.000Z");
  assert.equal(records[0].severity, "medium");
  assert.deepEqual(JSON.parse(records[0].unmapped_json), { vendor: { score: 91 } });
  assert.equal(records[1].timestamp_utc, null);
  assert.equal(records[1].severity, "unknown");
  assert.equal(JSON.parse(records[1].mapped_json).timestamp, "11/22/2026 03:00");
  const repeated = await importer.importFile({ filePath: file, evidenceId, toolName: "Fixture Scanner", format: "jsonl", mapping });
  assert.equal(repeated.reused, true);
  assert.equal(repeated.scannerImportId, result.scannerImportId);
  assert.equal(importer.listImports().length, 1);
});

test("scanner JSON documents are bounded and timestamps require an explicit zone", () => {
  assert.equal(normalizeTimestamp("2026-11-22T03:00:00Z"), "2026-11-22T03:00:00.000Z");
  assert.equal(normalizeTimestamp("2026-11-22 03:00:00"), null);
  assert.equal(normalizeTimestamp("11/22/2026 03:00"), null);
});

test("Plaso qualification accepts only fixture-qualified storage versions", (t) => {
  let Database;
  try { Database = require("better-sqlite3"); } catch (error) {
    if (error?.code === "ERR_DLOPEN_FAILED") return t.skip("better-sqlite3 is unavailable in this Node runtime");
    throw error;
  }
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p3-plaso-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const create = (version) => {
    const file = path.join(root, `${version}.plaso`);
    const db = new Database(file);
    db.exec("CREATE TABLE metadata (key TEXT, value TEXT); CREATE TABLE event(timestamp INTEGER, _event_data_identifier TEXT); CREATE TABLE event_data(_identifier INTEGER PRIMARY KEY, _data BLOB)");
    db.prepare("INSERT INTO metadata(key,value) VALUES('format_version',?)").run(version);
    db.close();
    return file;
  };
  assert.deepEqual(Object.keys(SUPPORTED_PLASO_FORMATS).sort(), ["20230327", "20260512"]);
  assert.equal(validatePlasoFile(create("20230327")).valid, true);
  const unknown = validatePlasoFile(create("20990101"));
  assert.equal(unknown.valid, false);
  assert.equal(unknown.recognized, true);
  assert.match(unknown.reason, /Unsupported Plaso storage format 20990101/);
});
