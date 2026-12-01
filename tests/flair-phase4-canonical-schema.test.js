/**
 * FLAIR-P4-001 — canonical investigation schema.
 *
 * These tests pin the parts of docs/FLAIR_DATA_MODEL.md that later phases depend
 * on: the forensic event envelope, typed facets, detection rules/hits/evidence
 * separated per tool, and the analyst workflow tables. They also pin the two
 * constraints that make the model honest — a missing timestamp is never stored as
 * epoch zero, and an analyst edit is never destructive.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { DuckDBInstance } = require("@duckdb/node-api");
const { migrateAnalytics, ANALYTICS_MIGRATIONS } = require("../electron/storage/analytics-migrations");
const { migrateMetadata, METADATA_MIGRATIONS } = require("../electron/storage/metadata-migrations");
const { openSqlite } = require("../electron/storage/sqlite");
const { AnalystService } = require("../electron/cases/analyst-service");

async function analyticsDb(t) {
  const instance = await DuckDBInstance.create(":memory:");
  const connection = await instance.connect();
  await migrateAnalytics(connection);
  t.after(() => {
    try { connection.closeSync(); } catch {}
    try { instance.closeSync(); } catch {}
  });
  return connection;
}

function metadataDb(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p4-schema-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dbPath = path.join(root, "metadata.sqlite");
  migrateMetadata(dbPath);
  const db = openSqlite(dbPath);
  t.after(() => { try { db.close(); } catch {} });
  db.prepare(
    `INSERT INTO cases(case_id, name, status, created_at_utc, updated_at_utc, default_timezone, workspace_format_version)
     VALUES ('case-1', 'Phase 4', 'open', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 'UTC', 1)`,
  ).run();
  return db;
}

async function tables(connection) {
  const result = await connection.runAndReadAll(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main' ORDER BY table_name",
  );
  return result.getRowObjects().map((row) => row.table_name);
}

async function insertEvent(connection, overrides = {}) {
  const event = {
    record_id: "rec-1",
    case_id: "case-1",
    asset_id: "asset-1",
    evidence_id: "ev-1",
    collection_id: null,
    import_batch_id: "batch-1",
    tool_execution_id: null,
    native_output_id: null,
    timestamp_utc: "2026-01-01 10:00:00",
    timestamp_original: "2026-01-01 10:00:00",
    timezone_original: "UTC",
    timestamp_precision: "seconds",
    timestamp_status: "parsed",
    category: "process",
    action: "start",
    outcome: null,
    source_product: "windows",
    source_provider: "Microsoft-Windows-Sysmon",
    source_channel: "Microsoft-Windows-Sysmon/Operational",
    source_event_code: "1",
    severity: "info",
    user_name: "analyst",
    computer_name: "WS01",
    message: "process start",
    summary: null,
    source_locator: "evtx/1.evtx#record=7",
    source_record_key: "record:7",
    parser_id: "irflow.evtx",
    parser_version: "1",
    raw_record_json: "{}",
    created_at_utc: "2026-01-01T10:00:05.000Z",
    ...overrides,
  };
  const columns = Object.keys(event);
  await connection.run(
    `INSERT INTO forensic_events(${columns.join(", ")}) VALUES (${columns.map(() => "?").join(", ")})`,
    columns.map((column) => event[column]),
  );
  return event;
}

test("analytics migration v2 adds the canonical tables and records its version", async (t) => {
  const connection = await analyticsDb(t);
  const names = await tables(connection);
  for (const table of [
    "forensic_events",
    "process_facets",
    "file_facets",
    "network_facets",
    "registry_facets",
    "authentication_facets",
    "parsed_artifacts",
    "record_observations",
    "detection_rules",
    "detection_hits",
    "detection_evidence",
    "correlations",
    "correlation_members",
    "authentication_entities",
    "authentication_edges",
    "authentication_edge_events",
  ]) {
    assert.ok(names.includes(table), `missing canonical table ${table}`);
  }
  const versions = await connection.runAndReadAll("SELECT version, name FROM flair_schema_migrations ORDER BY version");
  assert.deepEqual(
    versions.getRowObjects().map((row) => [Number(row.version), row.name]),
    [
      [1, "analytics-control-plane"],
      [2, "phase4-canonical-investigation-schema"],
      [3, "phase5-case-state-revision"],
      [4, "phase4-ingest-staging"],
    ],
  );
  // The canonical schema is additive: re-running the migration set is a no-op.
  assert.equal(await migrateAnalytics(connection).then((result) => result.version), Math.max(...ANALYTICS_MIGRATIONS.map((m) => m.version)));
});

test("forensic_events keeps missing and invalid timestamps NULL, never epoch zero", async (t) => {
  const connection = await analyticsDb(t);
  await insertEvent(connection, { record_id: "rec-missing", timestamp_utc: null, timestamp_original: null, timestamp_status: "missing" });
  await insertEvent(connection, { record_id: "rec-invalid", timestamp_utc: null, timestamp_original: "not a date", timestamp_status: "invalid", source_record_key: "record:8" });

  const rows = await connection.runAndReadAll("SELECT record_id, timestamp_utc, timestamp_original, timestamp_status FROM forensic_events ORDER BY record_id");
  assert.deepEqual(rows.getRowObjects().map((row) => [row.record_id, row.timestamp_utc, row.timestamp_status]), [
    ["rec-invalid", null, "invalid"],
    ["rec-missing", null, "missing"],
  ]);

  // A status outside the documented set is rejected outright rather than defaulted.
  await assert.rejects(
    () => insertEvent(connection, { record_id: "rec-bad", timestamp_status: "guessed", source_record_key: "record:9" }),
    /CHECK|constraint/i,
  );
});

test("evidence-scoped dedup keeps one event while two tools file two detection hits", async (t) => {
  const connection = await analyticsDb(t);
  await insertEvent(connection);
  // Same evidence + parser + native record key cannot be imported twice.
  await assert.rejects(() => insertEvent(connection, { record_id: "rec-duplicate" }), /UNIQUE|constraint/i);

  await connection.run(
    `INSERT INTO detection_rules(rule_key, rule_sha256, rule_id, title, ruleset_name, level, source_uri)
     VALUES ('suspicious-powershell', 'sha-a', 'rulex', 'Suspicious PowerShell', 'hayabusa/builtin', 'high', 'file://rules/a.yml')`,
  );
  for (const [hitId, toolExecution, nativeKey] of [
    ["hit-hayabusa", "exec-hayabusa", "hayabusa:hit-1"],
    ["hit-chainsaw", "exec-chainsaw", "chainsaw:hit-1"],
  ]) {
    await connection.run(
      `INSERT INTO detection_hits(detection_hit_id, case_id, asset_id, evidence_id, tool_execution_id, rule_key, rule_sha256,
                                  timestamp_utc, severity, title, source_locator, native_hit_key)
       VALUES (?, 'case-1', 'asset-1', 'ev-1', ?, 'suspicious-powershell', 'sha-a', TIMESTAMP '2026-01-01 10:00:00', 'high',
               'Suspicious PowerShell', 'out/' || ?, ?)`,
      [hitId, toolExecution, hitId, nativeKey],
    );
    await connection.run(
      `INSERT INTO detection_evidence(detection_hit_id, record_type, record_id, relationship) VALUES (?, 'forensic_event', 'rec-1', 'supports')`,
      [hitId],
    );
  }
  // Re-importing the same native hit under the same tool execution is a duplicate.
  await assert.rejects(
    () => connection.run(
      `INSERT INTO detection_hits(detection_hit_id, case_id, tool_execution_id, rule_key, rule_sha256, title, source_locator, native_hit_key)
       VALUES ('hit-dup', 'case-1', 'exec-hayabusa', 'suspicious-powershell', 'sha-a', 'Suspicious PowerShell', 'out/x', 'hayabusa:hit-1')`,
    ),
    /UNIQUE|constraint/i,
  );

  const supporting = await connection.runAndReadAll(
    "SELECT COUNT(*) AS hits FROM detection_evidence WHERE record_type = 'forensic_event' AND record_id = 'rec-1'",
  );
  assert.equal(Number(supporting.getRowObjects()[0].hits), 2);
  const events = await connection.runAndReadAll("SELECT COUNT(*) AS events FROM forensic_events");
  assert.equal(Number(events.getRowObjects()[0].events), 1);
});

test("typed facets are one row per record and stay joinable by record_id", async (t) => {
  const connection = await analyticsDb(t);
  await insertEvent(connection);
  await connection.run(
    `INSERT INTO process_facets(record_id, process_id, parent_process_id, image, command_line) VALUES ('rec-1', 4242, 1000, 'C:\\Windows\\System32\\cmd.exe', 'cmd.exe /c whoami')`,
  );
  await assert.rejects(
    () => connection.run(`INSERT INTO process_facets(record_id, process_id) VALUES ('rec-1', 9)`),
    /PRIMARY KEY|UNIQUE|constraint/i,
  );
  const joined = await connection.runAndReadAll(
    `SELECT e.record_id, p.image FROM forensic_events e JOIN process_facets p ON p.record_id = e.record_id`,
  );
  assert.equal(joined.getRowObjects()[0].image, "C:\\Windows\\System32\\cmd.exe");
});

test("metadata migration v8 adds analyst tables and enforces enums", (t) => {
  const db = metadataDb(t);
  const names = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((row) => row.name);
  for (const table of ["notes", "findings", "analyst_revisions", "record_links", "bookmarks", "tags", "tag_assignments", "analysis_result_sets", "analysis_result_records", "correlations", "correlation_members"]) {
    assert.ok(names.includes(table), `missing analyst table ${table}`);
  }
  const version = db.prepare("SELECT MAX(version) AS version FROM schema_migrations").get();
  assert.equal(Number(version.version), Math.max(...METADATA_MIGRATIONS.map((m) => m.version)));

  // CHECK constraints are the last line of defence if a future caller skips validation.
  assert.throws(
    () => db.prepare(
      `INSERT INTO findings(finding_id, case_id, title, severity, status, confidence, created_by, created_at_utc, modified_at_utc)
       VALUES ('f-bad', 'case-1', 'x', 'catastrophic', 'open', 'medium', 'a', 't', 't')`,
    ).run(),
    /CHECK|constraint/i,
  );
  assert.throws(
    () => db.prepare(
      `INSERT INTO findings(finding_id, case_id, title, severity, status, confidence, created_by, created_at_utc, modified_at_utc)
       VALUES ('f-bad2', 'case-1', 'x', 'high', 'probably', 'medium', 'a', 't', 't')`,
    ).run(),
    /CHECK|constraint/i,
  );
});

test("analyst edits append revisions and tombstone instead of deleting", (t) => {
  const db = metadataDb(t);
  const service = new AnalystService({ db, caseId: "case-1", now: () => "2026-01-01T00:00:00.000Z" });
  const note = service.createNote({ title: "Initial triage", bodyMarkdown: "TODO" });
  service.updateNote(note.noteId, { bodyMarkdown: "Confirmed C2 beacon" }, { changeSummary: "confirmed" });
  service.deleteNote(note.noteId, { reason: "duplicate" });

  const revisions = service.listRevisions("note", note.noteId);
  assert.deepEqual(revisions.map((revision) => revision.revisionNumber), [3, 2, 1]);

  const row = db.prepare("SELECT deleted_at_utc, revision FROM notes WHERE note_id = ?").get(note.noteId);
  assert.ok(row.deleted_at_utc);
  assert.equal(Number(row.revision), 3);
  assert.equal(db.prepare("SELECT COUNT(*) AS c FROM notes").get().c, 1, "notes are tombstoned, never removed");
  assert.equal(service.listNotes().length, 0);
  assert.equal(service.listNotes({ includeDeleted: true }).length, 1);

  // The audit trail is append-only: the service exposes no way to rewrite it.
  const actions = db.prepare("SELECT action FROM audit_events ORDER BY occurred_at_utc, action").all().map((row) => row.action);
  assert.deepEqual(actions, ["analyst.note.create", "analyst.note.delete", "analyst.note.update"]);
  assert.equal(typeof service.deleteAuditEvent, "undefined");
});
