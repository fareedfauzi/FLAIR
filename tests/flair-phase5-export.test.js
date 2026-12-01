/**
 * FLAIR-P5-001…P5-008 — Stage 3 export round trip.
 *
 * The exporter is only correct if an independent reader can validate what it
 * wrote, so every test here finishes by running the reference reader
 * (`validateExportDirectory`) against the produced directory rather than trusting
 * the exporter's own return value.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { DuckDBInstance } = require("@duckdb/node-api");
const { migrateAnalytics } = require("../electron/storage/analytics-migrations");
const { migrateMetadata } = require("../electron/storage/metadata-migrations");
const { openSqlite } = require("../electron/storage/sqlite");
const { Stage3Exporter } = require("../electron/export/stage3-exporter");
const { validateExportDirectory } = require("../electron/export/stage3-reader");
const { ExportCancelledError } = require("../electron/export/contract");

// Every canonical identifier in Stage 3 is a lowercase UUID (data model §5.1), so
// the fixture uses real UUID shapes rather than readable labels.
const ids = {
  case: "11111111-1111-7111-8111-111111111111",
  asset: "22222222-2222-7222-8222-222222222222",
  collection: "33333333-3333-7333-8333-333333333333",
  ev1: "44444444-4444-7444-8444-444444444444",
  ev2: "55555555-5555-7555-8555-555555555555",
  job1: "66666666-6666-7666-8666-666666666666",
  job2: "77777777-7777-7777-8777-777777777777",
  attempt1: "88888888-8888-7888-8888-888888888888",
  exec1: "99999999-9999-7999-8999-999999999999",
  native1: "aaaaaaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa",
  note1: "bbbbbbbb-bbbb-7bbb-8bbb-bbbbbbbbbbbb",
  finding1: "cccccccc-cccc-7ccc-8ccc-cccccccccccc",
  bookmark1: "dddddddd-dddd-7ddd-8ddd-dddddddddddd",
  tag1: "eeeeeeee-eeee-7eee-8eee-eeeeeeeeeeee",
  event1: "12121212-1212-7212-8212-121212121212",
  event2: "13131313-1313-7313-8313-131313131313",
  event3: "14141414-1414-7414-8414-141414141414",
  event4: "15151515-1515-7515-8515-151515151515",
  event5: "18181818-1818-7818-8818-181818181818",
  artifact1: "16161616-1616-7616-8616-161616161616",
  hit1: "17171717-1717-7717-8717-171717171717",
};
const CASE_ID = ids.case;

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

/**
 * Build a whole workspace-shaped fixture: metadata DB with a case, one collection
 * with two evidence items, a completed job with an attempt/tool execution and one
 * catalogued native output, plus an analyst note, tag and relationship.
 */
function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "flair-p5-export-"));
  const workspace = path.join(root, "Case-WS01");
  fs.mkdirSync(path.join(workspace, "native-outputs", ids.job1, ids.attempt1), { recursive: true });
  const nativeBytes = "hayabusa,csv,output\n";
  fs.writeFileSync(path.join(workspace, "native-outputs", ids.job1, ids.attempt1, "timeline.csv"), nativeBytes);
  const dbPath = path.join(workspace, "metadata.sqlite");
  migrateMetadata(dbPath);
  const db = openSqlite(dbPath);
  t.after(() => {
    try { db.close(); } catch {}
    fs.rmSync(root, { recursive: true, force: true });
  });

  db.prepare(
    `INSERT INTO cases(case_id, name, status, created_at_utc, updated_at_utc, default_timezone, workspace_format_version)
     VALUES (?, 'Phase 5 export', 'open', '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z', 'UTC', 1)`,
  ).run(ids.case);
  db.prepare(
    `INSERT INTO assets(asset_id, case_id, asset_type, display_name, created_at_utc, updated_at_utc, metadata_json)
     VALUES (?, ?, 'workstation', 'WS01', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '{"os":"Windows 11"}')`,
  ).run(ids.asset, ids.case);
  db.prepare(
    `INSERT INTO evidence_collections(collection_id, case_id, name, collector, acquired_at_utc, imported_at_utc, source_timezone, metadata_json)
     VALUES (?, ?, 'Triage collection', 'KAPE', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', 'UTC', '{}')`,
  ).run(ids.collection, ids.case);
  const insertEvidence = db.prepare(
    `INSERT INTO evidence_items(evidence_id, collection_id, asset_id, artifact_type, original_path, current_path, relative_path,
       size_bytes, availability, metadata_json, created_at_utc, updated_at_utc)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'available', '{}', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`,
  );
  insertEvidence.run(ids.ev1, ids.collection, ids.asset, "evtx", "C:/triage/Security.evtx", path.join(workspace, "Security.evtx"), "Security.evtx", 4096);
  insertEvidence.run(ids.ev2, ids.collection, ids.asset, "evtx", "C:/triage/System.evtx", path.join(workspace, "System.evtx"), "System.evtx", 2048);

  const insertJob = db.prepare(
    `INSERT INTO processing_jobs(job_id, case_id, adapter_id, adapter_version, state, priority, resource_json, input_json, config_json, progress_json, error_json, created_at_utc, updated_at_utc, completed_at_utc)
     VALUES (?, ?, ?, '1.0.0', ?, 0, '{}', ?, '{}', ?, ?, '2026-01-01T00:00:00.000Z', '2026-01-01T00:10:00.000Z', '2026-01-01T00:10:00.000Z')`,
  );
  insertJob.run(ids.job1, ids.case, "yamato.hayabusa", "completed",
    JSON.stringify({ evidenceId: ids.ev1, artifactType: "evtx", sizeBytes: 4096 }),
    JSON.stringify({ inputCount: 1, outputCount: 3, warnings: [] }), null);
  insertJob.run(ids.job2, ids.case, "yamato.chainsaw", "failed",
    JSON.stringify({ evidenceId: ids.ev2, artifactType: "evtx" }), "{}", JSON.stringify({ code: "TOOL_CRASH" }));

  db.prepare(
    `INSERT INTO job_attempts(attempt_id, job_id, attempt_number, state, started_at_utc, ended_at_utc, process_id, exit_code, signal, stdout_path, stderr_path, error_json)
     VALUES (?, ?, 1, 'completed', '2026-01-01T00:00:00.000Z', '2026-01-01T00:10:00.000Z', 4242, 0, NULL, NULL, NULL, NULL)`,
  ).run(ids.attempt1, ids.job1);
  db.prepare(
    `INSERT INTO tool_executions(execution_id, attempt_id, tool_id, tool_version, executable_path, executable_sha256, argv_json, working_directory, rules_sha256, started_at_utc, ended_at_utc, exit_code)
     VALUES (?, ?, 'hayabusa', '2.16.0', 'C:/tools/hayabusa.exe', ?, ?, 'C:/tools', NULL, '2026-01-01T00:00:00.000Z', '2026-01-01T00:10:00.000Z', 0)`,
  ).run(ids.exec1, ids.attempt1, "a".repeat(64), JSON.stringify(["csv-timeline"]));
  db.prepare(
    `INSERT INTO native_outputs(native_output_id, job_id, attempt_id, relative_path, media_type, size_bytes, sha256, validation_state, immutable_at_utc)
     VALUES (?, ?, ?, ?, 'text/csv', ?, ?, 'validated', '2026-01-01T00:10:00.000Z')`,
  ).run(ids.native1, ids.job1, ids.attempt1, `native-outputs/${ids.job1}/${ids.attempt1}/timeline.csv`, Buffer.byteLength(nativeBytes),
    crypto.createHash("sha256").update(nativeBytes).digest("hex"));

  const now = "2026-01-02T00:00:00.000Z";
  db.prepare(
    `INSERT INTO notes(note_id, case_id, title, body_markdown, created_by, created_at_utc, modified_at_utc, revision)
     VALUES (?, ?, 'First pass', 'Suspicious logon on WS01.', 'analyst', ?, ?, 2)`,
  ).run(ids.note1, ids.case, now, now);
  db.prepare(
    `INSERT INTO findings(finding_id, case_id, title, summary, severity, status, confidence, created_by, created_at_utc, modified_at_utc, revision)
     VALUES (?, ?, 'Credential access', 'LSASS handled by unusual parent.', 'high', 'open', 'high', 'analyst', ?, ?, 1)`,
  ).run(ids.finding1, ids.case, now, now);
  db.prepare(
    `INSERT INTO bookmarks(bookmark_id, case_id, record_id, label, created_by, created_at_utc)
     VALUES (?, ?, ?, 'Pivot point', 'analyst', ?)`,
  ).run(ids.bookmark1, ids.case, ids.event1, now);
  db.prepare(
    `INSERT INTO tags(tag_id, case_id, normalized_name, display_name, color, created_by, created_at_utc)
     VALUES (?, ?, 'c2', 'C2', '#ff0000', 'analyst', ?)`,
  ).run(ids.tag1, ids.case, now);
  db.prepare(
    `INSERT INTO tag_assignments(tag_id, target_type, target_id, created_by, created_at_utc) VALUES (?, 'event', ?, 'analyst', ?)`,
  ).run(ids.tag1, ids.event1, now);
  db.prepare(
    `INSERT INTO record_links(link_id, case_id, subject_type, subject_id, object_type, object_id, relationship, rationale, created_by, created_at_utc)
     VALUES ('link-1', ?, 'event', ?, 'artifact', ?, 'supports', 'same process', 'analyst', ?)`,
  ).run(ids.case, ids.event1, ids.artifact1, now);

  return { root, workspace, db };
}

async function insertEvent(connection, overrides = {}) {
  const event = {
    record_id: ids.event1,
    case_id: ids.case,
    asset_id: ids.asset,
    evidence_id: ids.ev1,
    collection_id: ids.collection,
    import_batch_id: "batch-1",
    tool_execution_id: ids.exec1,
    native_output_id: ids.native1,
    timestamp_utc: "2026-01-01 10:00:00",
    timestamp_original: "2026-01-01 10:00:00",
    timezone_original: "UTC",
    timestamp_precision: "seconds",
    timestamp_status: "parsed",
    category: "process",
    action: "start",
    outcome: "success",
    source_product: "windows",
    source_provider: "Microsoft-Windows-Sysmon",
    source_channel: "Microsoft-Windows-Sysmon/Operational",
    source_event_code: "1",
    severity: "info",
    user_name: "WS01\\analyst",
    computer_name: "WS01",
    message: "process start",
    summary: "powershell.exe started",
    source_locator: "evtx/1.evtx#record=7",
    source_record_key: "record:7",
    parser_id: "irflow.evtx",
    parser_version: "1",
    raw_record_json: JSON.stringify({ EventID: 1 }),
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

async function seedAnalytics(connection) {
  await insertEvent(connection);
  await insertEvent(connection, {
    record_id: ids.event2, timestamp_utc: "2026-01-01 10:00:00", source_record_key: "record:8",
    category: "network", action: "connect",
  });
  await insertEvent(connection, {
    record_id: ids.event3, timestamp_utc: "2026-02-14 23:59:59", source_record_key: "record:9",
    category: "authentication", action: "logon", timestamp_status: "parsed",
  });
  // Two events share a timestamp so the within-partition tie-break is exercised.
  await insertEvent(connection, {
    record_id: ids.event5, timestamp_utc: "2026-01-01 10:00:00", source_record_key: "record:11",
    category: "registry", action: "set-value",
  });
  // A missing timestamp must land in the unknown partition with a NULL timestamp.
  await insertEvent(connection, {
    record_id: ids.event4, timestamp_utc: null, timestamp_original: null, timestamp_status: "missing",
    source_record_key: "record:10", category: "file", action: "create",
  });

  await connection.run(
    `INSERT INTO process_facets(record_id, process_id, parent_process_id, image, command_line, hashes_json)
     VALUES (?, 4242, 4000, ?, 'powershell -nop', '{"sha256":"ab"}')`,
    [ids.event1, "C:\\Windows\\System32\\powershell.exe"],
  );
  await connection.run(
    `INSERT INTO parsed_artifacts(artifact_record_id, case_id, asset_id, evidence_id, import_batch_id, artifact_type, artifact_schema_version, primary_timestamp_utc, source_locator, parser_id, parser_version, payload_json)
     VALUES (?, ?, ?, ?, 'batch-1', 'srum_application', '1.0.0', '2026-01-01 09:00:00', 'srum/1', 'irflow.srum', '1', '{"bytes":10}')`,
    [ids.artifact1, ids.case, ids.asset, ids.ev1],
  );
  await connection.run(
    `INSERT INTO detection_rules(rule_key, rule_sha256, rule_id, title, namespace, ruleset_name, rule_version, level, status, author, tags_json, source_uri)
     VALUES ('rule-1', ?, 'abcd-0001', 'Suspicious PowerShell', 'builtin', 'hayabusa', '1', 'high', 'stable', 'Yamato', '[]', 'rules/ps.yml')`,
    ["b".repeat(64)],
  );
  await connection.run(
    `INSERT INTO detection_hits(detection_hit_id, case_id, asset_id, evidence_id, tool_execution_id, native_output_id, rule_key, rule_sha256, timestamp_utc, severity, title, source_locator, native_hit_key, details_json)
     VALUES (?, ?, ?, ?, ?, ?, 'rule-1', ?, '2026-01-01 10:00:00', 'high', 'Suspicious PowerShell', 'hayabusa/csv#1', 'native-key-1', '{"count":1}')`,
    [ids.hit1, ids.case, ids.asset, ids.ev1, ids.exec1, ids.native1, "b".repeat(64)],
  );
  await connection.run(
    `INSERT INTO detection_evidence(detection_hit_id, record_type, record_id, relationship, match_detail_json)
     VALUES (?, 'event', ?, 'triggered-by', '{}')`,
    [ids.hit1, ids.event1],
  );
}

async function runExport({ db, workspace, connection, options = {} }) {
  const exporter = new Stage3Exporter({
    metadataDb: db,
    analyticsConnection: connection,
    caseId: CASE_ID,
    workspacePath: workspace,
    generator: { name: "FLAIR", version: "1.0.16" },
    clock: () => new Date("2026-03-01T12:00:00.000Z"),
  });
  return exporter.run(options);
}

test("an export round-trips through the reference reader", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);

  const result = await runExport({ db, workspace, connection, options: { includeNativeOutputs: true, projections: ["timesketch-1"] } });

  assert.equal(result.status, "complete-with-gaps", "a failed job is a documented gap, not a silent omission");
  assert.match(path.basename(result.directory), new RegExp(`^FLAIR-${ids.case}-[0-9a-f-]{36}$`));
  assert.equal(fs.existsSync(path.join(result.directory, "manifest.json")), true);
  assert.equal(fs.existsSync(path.join(result.directory, "checksums.sha256")), true);
  assert.equal(fs.existsSync(path.join(result.directory, "case", "case.json")), true);
  assert.equal(fs.existsSync(path.join(result.directory, "data", "events", "year=2026", "month=01")), true);
  assert.equal(fs.existsSync(path.join(result.directory, "data", "events", "year=unknown", "month=unknown")), true, "a missing timestamp gets its own partition");
  assert.equal(fs.existsSync(path.join(result.directory, "data", "artifacts", "type=srum_application")), true);
  assert.equal(fs.existsSync(path.join(result.directory, "data", "detections")), true);
  assert.equal(fs.existsSync(path.join(result.directory, "interoperability", "timesketch-1")), true);
  assert.equal(fs.existsSync(path.join(result.directory, "schemas", "event-1.0.0.schema.json")), true);

  const report = await validateExportDirectory(result.directory);
  assert.deepEqual(report.errors, [], `reference reader rejected the export: ${JSON.stringify(report.errors.slice(0, 3))}`);
  assert.equal(report.ok, true);
  assert.equal(report.manifest.contract, "flair.stage3");
  assert.equal(report.manifest.schema_version, "1.0.0");
  assert.equal(report.stats.datasets.events, 5);
  assert.equal(report.stats.datasets.artifacts, 1);
  assert.equal(report.stats.datasets.detections, 1);
  assert.equal(report.stats.datasets.notes, 1);
  assert.equal(report.stats.datasets.findings, 1);
  assert.equal(report.stats.datasets.tags, 1);
  assert.equal(report.stats.datasets.relationships, 1);
  assert.equal(report.manifest.completeness.failed_job_ids.includes(ids.job2), true);
  assert.equal(report.manifest.completeness.status, "complete-with-gaps");

  // The completed run is recorded in the export ledger with its manifest hash.
  const ledger = db.prepare("SELECT * FROM export_snapshots WHERE export_id=?").get(result.exportId);
  assert.equal(ledger.status, "completed");
  assert.equal(ledger.manifest_sha256, result.manifestSha256);
  assert.equal(ledger.root_hash, result.rootHash);
  assert.equal(ledger.destination_path, result.directory);

  // The unknown-timestamp partition really carries a NULL timestamp.
  const unknownPart = fs.readFileSync(
    path.join(result.directory, "data", "events", "year=unknown", "month=unknown", "part-000001.jsonl"), "utf8",
  ).trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(unknownPart.length, 1);
  assert.equal(unknownPart[0].record_id, ids.event4);
  assert.equal(unknownPart[0].timestamp.utc, null);
  assert.equal(unknownPart[0].timestamp.status, "missing");

  // The native output is catalogued and copied, with its verified hash.
  const nativeEntry = result.manifest.native_outputs.find((entry) => entry.native_output_id === ids.native1);
  assert.equal(nativeEntry.included, true);
  assert.equal(fs.existsSync(path.join(result.directory, nativeEntry.export_path)), true);

  // The temporary directory is gone once the export is finalized.
  assert.equal(fs.readdirSync(path.dirname(result.directory)).some((name) => name.includes(".incomplete")), false);
});

test("partition rotation respects the record threshold and never splits a record", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);

  const result = await runExport({ db, workspace, connection, options: { partMaxRecords: 2 } });
  const parts = fs.readdirSync(path.join(result.directory, "data", "events", "year=2026", "month=01"))
    .filter((name) => name.endsWith(".jsonl")).sort();
  assert.deepEqual(parts, ["part-000001.jsonl", "part-000002.jsonl"], "3 records in, 2 parts of 2 and 1");
  for (const part of parts) {
    const lines = fs.readFileSync(path.join(result.directory, "data", "events", "year=2026", "month=01", part), "utf8")
      .trim().split("\n");
    assert.ok(lines.length <= 2);
    for (const line of lines) JSON.parse(line);
  }
  const counts = result.manifest.files
    .filter((file) => file.path.startsWith("data/events/year=2026/month=01/"))
    .map((file) => file.records);
  assert.deepEqual(counts, [2, 1], "the first part fills to the threshold before rotating");
});

test("a single byte of mutation is detected by the reference reader", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);
  const result = await runExport({ db, workspace, connection });

  assert.equal((await validateExportDirectory(result.directory)).ok, true);
  const target = path.join(result.directory, "data", "events", "year=2026", "month=01", "part-000001.jsonl");
  const original = fs.readFileSync(target, "utf8");
  fs.writeFileSync(target, original.replace("process start", "process STARt"));

  const report = await validateExportDirectory(result.directory);
  assert.equal(report.ok, false);
  const codes = report.errors.map((error) => error.code);
  assert.ok(codes.includes("E_FILE_HASH"), `expected a hash failure, got ${JSON.stringify(codes)}`);

  // Editing the checksum too does not help: the manifest still disagrees with it.
  const checksumsPath = path.join(result.directory, "checksums.sha256");
  const mutated = crypto.createHash("sha256").update(fs.readFileSync(target)).digest("hex");
  fs.writeFileSync(checksumsPath, fs.readFileSync(checksumsPath, "utf8").replace(/^[0-9a-f]{64}(  data\/events\/year=2026\/month=01\/part-000001\.jsonl)$/m, `${mutated}$1`));
  const second = await validateExportDirectory(result.directory);
  assert.ok(second.errors.some((error) => error.code === "E_CHECKSUM_MISMATCH"));
});

test("an export with an unlisted extra file is rejected", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);
  const result = await runExport({ db, workspace, connection });
  fs.writeFileSync(path.join(result.directory, "data", "events", "smuggled.jsonl"), "{}\n");
  const report = await validateExportDirectory(result.directory);
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((error) => error.code === "E_FILE_UNLISTED"));
});

test("a 2.x export is rejected before any record is read", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);
  const result = await runExport({ db, workspace, connection });
  const manifestPath = path.join(result.directory, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  manifest.schema_version = "2.0.0";
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  const report = await validateExportDirectory(result.directory);
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((error) => error.code === "E_SCHEMA_UNSUPPORTED"));
});

test("an incomplete directory is never a valid export", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);
  const exporter = new Stage3Exporter({
    metadataDb: db, analyticsConnection: connection, caseId: CASE_ID, workspacePath: workspace,
    clock: () => new Date("2026-03-01T12:00:00.000Z"),
  });
  // Cancel on the first progress callback so the run stops mid-stream.
  await assert.rejects(
    () => exporter.run({ onProgress: () => exporter.cancel() }),
    (error) => error instanceof ExportCancelledError || error.code === "E_EXPORT_CANCELLED",
  );

  const exportsRoot = path.join(workspace, "exports");
  const leftovers = fs.readdirSync(exportsRoot);
  const incomplete = leftovers.filter((name) => name.includes(".incomplete"));
  assert.equal(incomplete.length, 1, `cancelled run must keep exactly one .incomplete directory, saw ${JSON.stringify(leftovers)}`);
  assert.equal(fs.existsSync(path.join(exportsRoot, incomplete[0], "manifest.json")), false);

  const report = await validateExportDirectory(path.join(exportsRoot, incomplete[0]));
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((error) => error.code === "E_MANIFEST_MISSING"));

  const ledger = db.prepare("SELECT status FROM export_snapshots ORDER BY started_at_utc DESC").all();
  assert.ok(ledger.some((row) => row.status === "cancelled"));
});

test("a redaction profile removes credential material without breaking validation", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);
  await connection.run(
    "UPDATE process_facets SET command_line = ? WHERE record_id = ?",
    ["net use \\\\host\\share /user:admin Password=P@ssw0rd!", ids.event1],
  );

  const result = await runExport({ db, workspace, connection, options: { redactionProfile: "credentials" } });
  const report = await validateExportDirectory(result.directory);
  assert.deepEqual(report.errors, []);
  assert.equal(result.manifest.options.redaction_profile.applied, true);

  const part = fs.readFileSync(
    path.join(result.directory, "data", "events", "year=2026", "month=01", "part-000001.jsonl"), "utf8",
  );
  assert.equal(part.includes("P@ssw0rd!"), false, "the credential must not survive the export");
  const redactedRecords = part.trim().split("\n").map((line) => JSON.parse(line));
  const redactedEvent = redactedRecords.find((record) => record.record_id === ids.event1);
  assert.deepEqual(redactedEvent.facets.process.command_line, {
    redacted: true,
    policy: "flair.redaction/credentials@1",
  });
});

test("without redaction the record content is untouched", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);
  const result = await runExport({ db, workspace, connection });
  const part = fs.readFileSync(
    path.join(result.directory, "data", "events", "year=2026", "month=01", "part-000001.jsonl"), "utf8",
  );
  const records = part.trim().split("\n").map((line) => JSON.parse(line));
  const first = records.find((record) => record.record_id === ids.event1);
  assert.equal(first.facets.process.command_line, "powershell -nop");
  assert.equal(result.manifest.options.redaction_profile, null);
});

test("a mid-run failure records 'failed', writes no manifest and leaves one .incomplete", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);

  // Fail after the first streamed batch: the export has written files but can
  // never be completed, which is exactly the state the ledger must describe.
  await assert.rejects(runExport({
    db,
    workspace,
    connection,
    options: {
      onProgress: () => { throw new Error("disk went away"); },
    },
  }));

  const ledger = db.prepare("SELECT status, manifest_sha256, destination_path, error_json FROM export_snapshots").all();
  assert.equal(ledger.length, 1);
  assert.equal(ledger[0].status, "failed");
  assert.equal(ledger[0].manifest_sha256, null);
  assert.equal(ledger[0].destination_path, null);
  assert.match(ledger[0].error_json, /disk went away/);

  // The half-written directory stays behind, marked incomplete, and never validates.
  const exportsDir = path.join(workspace, "exports");
  const incomplete = fs.readdirSync(exportsDir).filter((name) => name.includes(".incomplete"));
  assert.equal(incomplete.length, 1);
  assert.equal(fs.existsSync(path.join(exportsDir, incomplete[0], "manifest.json")), false);
  const report = await validateExportDirectory(path.join(exportsDir, incomplete[0]));
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((error) => error.code === "E_MANIFEST_MISSING"));
});

test("the ledger records the snapshot revisions and the manifest hash on success", async (t) => {
  const { db, workspace } = fixture(t);
  const connection = await analyticsDb(t);
  await seedAnalytics(connection);
  const result = await runExport({ db, workspace, connection });

  const row = db.prepare("SELECT * FROM export_snapshots WHERE export_id = ?").get(result.exportId);
  assert.equal(row.status, "completed");
  assert.equal(row.contract, "flair.stage3");
  assert.equal(row.schema_version, "1.0.0");
  assert.equal(row.destination_path, result.directory);
  assert.equal(row.manifest_sha256, crypto.createHash("sha256").update(fs.readFileSync(path.join(result.directory, "manifest.json"))).digest("hex"));
  assert.equal(row.root_hash, result.manifest.root_hash.value);
  assert.ok(row.case_revision >= 1, "inserting the running row bumps the case revision");
  assert.equal(row.completed_at_utc, result.manifest.created_at_utc);
});
